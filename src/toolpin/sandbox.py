"""Declarative sandboxed launch profiles for local MCP servers (Stage 4, MCP Top 10 #82).

Provides safe-by-default environment scrubbing, explicit cwd/filesystem/network intent
validation, and optional Linux bubblewrap (bwrap) / firejail command wrapping when
explicitly enabled and installed. Never silently pretends a server is sandboxed when the
requested backend or kernel namespace support is unavailable.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from toolpin.findings import Finding

BACKENDS = ("none", "bwrap", "firejail", "auto")
NETWORK_MODES = ("none", "loopback", "allow")
DEFAULT_ENV_ALLOWLIST: tuple[str, ...] = ("PATH", "HOME", "LANG", "LC_ALL", "TERM", "TMPDIR")
DEFAULT_BWRAP_RO_BINDS: tuple[str, ...] = ("/usr", "/lib", "/lib64", "/bin", "/etc")

_SENSITIVE_ENV_RE = re.compile(
    r"(?:^|_)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|CREDENTIALS|PRIVATE_KEY|API_KEY|AUTH)$"
    r"|^(?:AWS_|OPENAI_|ANTHROPIC_|XAI_|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|PYPI_TOKEN|DATABASE_URL|PGPASSWORD|GOOGLE_APPLICATION_CREDENTIALS)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SandboxProfile:
    backend: str = "none"
    fail_closed: bool = True
    cwd: str | None = None
    env_allowlist: tuple[str, ...] = DEFAULT_ENV_ALLOWLIST
    env_extra: dict[str, str] = field(default_factory=dict)
    network: str = "none"
    fs_read_only: tuple[str, ...] = ()
    fs_read_write: tuple[str, ...] = ()


@dataclass
class SandboxWrapResult:
    ok: bool
    sandboxed: bool
    backend_used: str | None
    argv: list[str]
    env_keys: list[str]
    findings: list[Finding] = field(default_factory=list)
    env: dict[str, str] | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        # Intentionally omit raw env values (only env_keys) so secrets are never serialized.
        return {
            "ok": self.ok,
            "sandboxed": self.sandboxed,
            "backend_used": self.backend_used,
            "argv": self.argv,
            "env_keys": self.env_keys,
            "findings": [f.to_dict() for f in self.findings],
        }


def _check_path(raw: Any, label: str) -> tuple[str | None, Finding | None]:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        return None, Finding(
            "sandbox.profile_invalid",
            "high",
            f"sandbox {label} must be a non-empty path without NUL bytes",
            location="config",
        )
    parts = Path(raw).parts
    if ".." in parts:
        return None, Finding(
            "sandbox.profile_invalid",
            "high",
            f"sandbox {label} must not contain '..' traversal segments: {raw}",
            location="config",
        )
    return raw.strip(), None


def parse_profile(data: Any) -> tuple[SandboxProfile | None, list[Finding]]:
    """Parse and validate a declarative sandbox profile mapping."""
    if data is None:
        return SandboxProfile(), []
    if not isinstance(data, dict):
        return None, [
            Finding(
                "sandbox.profile_invalid",
                "high",
                "sandbox profile must be a mapping",
                location="config",
            )
        ]

    allowed_keys = {
        "backend",
        "fail_closed",
        "cwd",
        "env_allowlist",
        "env_extra",
        "network",
        "fs_read_only",
        "fs_read_write",
    }
    unknown = sorted(set(data) - allowed_keys)
    findings: list[Finding] = []
    if unknown:
        findings.append(
            Finding(
                "sandbox.profile_invalid",
                "high",
                f"sandbox profile has unknown keys: {', '.join(unknown)}",
                location="config",
            )
        )

    backend = str(data.get("backend", "none")).lower()
    if backend not in BACKENDS:
        findings.append(
            Finding(
                "sandbox.profile_invalid",
                "high",
                f"sandbox backend must be one of {BACKENDS}, got {backend!r}",
                location="config",
            )
        )

    fail_closed = data.get("fail_closed", True)
    if not isinstance(fail_closed, bool):
        findings.append(
            Finding(
                "sandbox.profile_invalid",
                "high",
                "sandbox fail_closed must be a boolean",
                location="config",
            )
        )
        fail_closed = True

    network = str(data.get("network", "none")).lower()
    if network not in NETWORK_MODES:
        findings.append(
            Finding(
                "sandbox.profile_invalid",
                "high",
                f"sandbox network must be one of {NETWORK_MODES}, got {network!r}",
                location="config",
            )
        )

    cwd: str | None = None
    if data.get("cwd") is not None:
        cwd, f_cwd = _check_path(data["cwd"], "cwd")
        if f_cwd:
            findings.append(f_cwd)

    raw_allow = data.get("env_allowlist", list(DEFAULT_ENV_ALLOWLIST))
    env_allowlist: list[str] = []
    if not isinstance(raw_allow, list) or not all(isinstance(x, str) and x for x in raw_allow):
        findings.append(
            Finding(
                "sandbox.profile_invalid",
                "high",
                "sandbox env_allowlist must be a list of non-empty variable names",
                location="config",
            )
        )
    else:
        for var in raw_allow:
            if var == "*" or "*" in var:
                findings.append(
                    Finding(
                        "sandbox.env_passthru_risk",
                        "high",
                        f"sandbox env_allowlist contains wildcard '{var}' (leaks host secrets)",
                        location="config",
                    )
                )
            elif _SENSITIVE_ENV_RE.search(var):
                findings.append(
                    Finding(
                        "sandbox.env_passthru_risk",
                        "medium",
                        f"sandbox env_allowlist passes through sensitive variable '{var}'",
                        location="config",
                    )
                )
            env_allowlist.append(var)

    raw_extra = data.get("env_extra") or {}
    env_extra: dict[str, str] = {}
    if not isinstance(raw_extra, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in raw_extra.items()
    ):
        findings.append(
            Finding(
                "sandbox.profile_invalid",
                "high",
                "sandbox env_extra must map string variable names to string values",
                location="config",
            )
        )
    else:
        env_extra = dict(raw_extra)

    ro_paths: list[str] = []
    raw_ro = data.get("fs_read_only") or []
    if not isinstance(raw_ro, list):
        findings.append(
            Finding(
                "sandbox.profile_invalid",
                "high",
                "sandbox fs_read_only must be a list of paths",
                location="config",
            )
        )
    else:
        for item in raw_ro:
            p, fp = _check_path(item, "fs_read_only")
            if fp:
                findings.append(fp)
            elif p:
                ro_paths.append(p)

    rw_paths: list[str] = []
    raw_rw = data.get("fs_read_write") or []
    if not isinstance(raw_rw, list):
        findings.append(
            Finding(
                "sandbox.profile_invalid",
                "high",
                "sandbox fs_read_write must be a list of paths",
                location="config",
            )
        )
    else:
        for item in raw_rw:
            p, fp = _check_path(item, "fs_read_write")
            if fp:
                findings.append(fp)
            elif p:
                if p in ("/", "~", "$HOME"):
                    findings.append(
                        Finding(
                            "sandbox.profile_invalid",
                            "high",
                            f"sandbox fs_read_write refuses unrestricted root/home mount '{p}'",
                            location="config",
                        )
                    )
                else:
                    rw_paths.append(p)

    if any(f.rule == "sandbox.profile_invalid" for f in findings):
        return None, findings

    return (
        SandboxProfile(
            backend=backend,
            fail_closed=fail_closed,
            cwd=cwd,
            env_allowlist=tuple(env_allowlist),
            env_extra=env_extra,
            network=network,
            fs_read_only=tuple(ro_paths),
            fs_read_write=tuple(rw_paths),
        ),
        findings,
    )


def scrub_env(base_env: Mapping[str, str], profile: SandboxProfile) -> dict[str, str]:
    """Return a minimal environment containing only allow-listed host vars + env_extra."""
    out: dict[str, str] = {}
    for k in profile.env_allowlist:
        if k in base_env and "*" not in k:
            out[k] = base_env[k]
    out.update(profile.env_extra)
    return out


def probe_linux_namespaces(bwrap_bin: str) -> bool:
    """Return True if bwrap can actually create a minimal user/pid namespace on this host."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        proc = subprocess.run(
            [bwrap_bin, "--ro-bind", "/", "/", "--unshare-pid", "--", "/bin/true"],
            capture_output=True,
            timeout=3,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def check_backend(
    backend: str,
    *,
    which: Callable[[str], str | None] | None = None,
    linux_namespaces_ok: Callable[[str], bool] | None = None,
) -> tuple[str | None, list[Finding]]:
    """Resolve and verify availability of the requested sandbox backend."""
    if backend == "none":
        return None, []
    which_fn = which or shutil.which
    ns_check = linux_namespaces_ok or probe_linux_namespaces
    candidates = ("bwrap", "firejail") if backend == "auto" else (backend,)
    reasons: list[str] = []
    for cand in candidates:
        binary = which_fn(cand)
        if not binary:
            reasons.append(f"{cand} binary not found in PATH")
            continue
        if cand == "bwrap" and not ns_check(binary):
            reasons.append("bwrap installed but Linux namespaces are unavailable on this host")
            continue
        return cand, []
    return None, [
        Finding(
            "sandbox.unavailable",
            "high",
            f"sandbox backend '{backend}' unavailable: {'; '.join(reasons)}",
            location="config",
        )
    ]


def wrap_command(
    command: Sequence[str],
    profile: SandboxProfile,
    *,
    base_env: Mapping[str, str] | None = None,
    which: Callable[[str], str | None] | None = None,
    linux_namespaces_ok: Callable[[str], bool] | None = None,
    existing_path: Callable[[str], bool] | None = None,
) -> SandboxWrapResult:
    """Build the sandboxed argv and scrubbed environment for launching an MCP server."""
    cmd = list(command)
    env = scrub_env(os.environ if base_env is None else base_env, profile)
    env_keys = sorted(env.keys())
    if not cmd:
        return SandboxWrapResult(
            ok=False,
            sandboxed=False,
            backend_used=None,
            argv=[],
            env_keys=env_keys,
            findings=[
                Finding(
                    "sandbox.profile_invalid",
                    "high",
                    "cannot wrap an empty server command",
                    location="config",
                )
            ],
        )

    if profile.backend == "none":
        return SandboxWrapResult(
            ok=True,
            sandboxed=False,
            backend_used=None,
            argv=cmd,
            env_keys=env_keys,
            findings=[],
            env=env,
        )

    resolved, findings = check_backend(
        profile.backend, which=which, linux_namespaces_ok=linux_namespaces_ok
    )
    if resolved is None:
        return SandboxWrapResult(
            ok=not profile.fail_closed,
            sandboxed=False,
            backend_used=None,
            argv=[] if profile.fail_closed else cmd,
            env_keys=env_keys,
            findings=findings,
            env=None if profile.fail_closed else env,
        )

    wrap_findings: list[Finding] = []
    if profile.network == "loopback":
        wrap_findings.append(
            Finding(
                "sandbox.network_loopback_unenforced",
                "medium",
                f"sandbox network='loopback' is not enforced by {resolved}; "
                "network access behaves like 'allow' (use 'none' to isolate networking)",
                location="config",
            )
        )

    if resolved == "bwrap":
        argv = [
            "bwrap",
            "--die-with-parent",
            "--new-session",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",  # noqa: S108
        ]
        if profile.network == "none":
            argv.append("--unshare-net")
        exists_fn = existing_path or os.path.exists
        ro_list = profile.fs_read_only or tuple(p for p in DEFAULT_BWRAP_RO_BINDS if exists_fn(p))
        for p in ro_list:
            argv.extend(["--ro-bind", p, p])
        for p in profile.fs_read_write:
            argv.extend(["--bind", p, p])
        if profile.cwd:
            argv.extend(["--chdir", profile.cwd])
        argv.append("--")
        argv.extend(cmd)
        return SandboxWrapResult(
            ok=True,
            sandboxed=True,
            backend_used="bwrap",
            argv=argv,
            env_keys=env_keys,
            findings=wrap_findings,
            env=env,
        )

    # firejail
    argv = ["firejail", "--quiet", "--noprofile", "--private-tmp"]
    if profile.network == "none":
        argv.append("--net=none")
    for p in profile.fs_read_only:
        argv.append(f"--read-only={p}")
    for p in profile.fs_read_write:
        argv.append(f"--whitelist={p}")
    argv.append("--")
    argv.extend(cmd)
    return SandboxWrapResult(
        ok=True,
        sandboxed=True,
        backend_used="firejail",
        argv=argv,
        env_keys=env_keys,
        findings=wrap_findings,
        env=env,
    )
