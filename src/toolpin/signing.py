"""Sigstore keyless signing and verification for toolpin.lock (Stage 3).

Signatures are stored as a Sigstore bundle sidecar (default: toolpin.lock.sigstore.json)
so toolpin.lock itself stays backward-compatible with v1 unsigned lockfiles.

The signed payload is the canonical JSON (toolpin.canonical.canonical_json) of the parsed
lockfile encoded as UTF-8, so reformatting whitespace does not break signatures while any
change to a pinned tool, catalog entry, server info or provenance invalidates the signature.

The sigstore package is an optional extra (pip install 'toolpin[signing]') and is imported
lazily only when signing or verifying with the default Sigstore backend. Unit tests and
offline callers can inject a SigningBackend implementation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from toolpin.canonical import canonical_json, sha256_hex
from toolpin.findings import Finding
from toolpin.lockfile import read_lock

BUNDLE_SUFFIX = ".sigstore.json"
_FULCIO_OTHERNAME_OID = "1.3.6.1.4.1.57264.1.7"
_FULCIO_ISSUER_V2_OID = "1.3.6.1.4.1.57264.1.8"
_FULCIO_ISSUER_V1_OID = "1.3.6.1.4.1.57264.1.1"


class SigningError(Exception):
    """Base error for lockfile signing/verification failures."""


class SigningUnavailableError(SigningError):
    """Raised when the optional sigstore dependency is not installed."""


class SignatureIdentityError(SigningError):
    """Raised when a signature is valid but its signer identity or OIDC issuer mismatches."""


@dataclass(frozen=True)
class VerifiedSignature:
    """Details extracted from a verified Sigstore bundle."""

    identity: str
    issuer: str
    digest: str
    bundle_media_type: str | None = None
    log_index: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "identity": self.identity,
            "issuer": self.issuer,
            "digest": self.digest,
        }
        if self.bundle_media_type is not None:
            out["bundle_media_type"] = self.bundle_media_type
        if self.log_index is not None:
            out["log_index"] = self.log_index
        return out


@dataclass
class VerificationResult:
    """Outcome of verifying a lockfile Sigstore sidecar bundle."""

    ok: bool
    findings: list[Finding] = field(default_factory=list)
    verified: VerifiedSignature | None = None
    bundle_path: str | None = None
    digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "bundle": self.bundle_path,
            "digest": self.digest,
            "verified": self.verified.to_dict() if self.verified else None,
            "findings": [f.to_dict() for f in self.findings],
        }


class SigningBackend(Protocol):
    """Pluggable Sigstore backend so tests can run completely offline."""

    def sign(
        self,
        payload: bytes,
        *,
        staging: bool = False,
        identity_token: str | None = None,
    ) -> str: ...

    def verify(
        self,
        payload: bytes,
        bundle_json: str,
        *,
        cert_identity: str | None = None,
        cert_identity_regexp: str | None = None,
        cert_oidc_issuer: str | None = None,
        staging: bool = False,
        offline: bool = False,
    ) -> VerifiedSignature: ...


def default_bundle_path(lock_path: str | Path) -> Path:
    """Return the default sidecar bundle path for a lockfile (<lock>.sigstore.json)."""
    return Path(f"{lock_path}{BUNDLE_SUFFIX}")


def lockfile_canonical_bytes(lock: dict[str, Any]) -> bytes:
    """Deterministic UTF-8 canonical JSON bytes of a lockfile, signed by Sigstore."""
    return canonical_json(lock).encode("utf-8")


def lockfile_digest(lock: dict[str, Any]) -> str:
    """sha256:<hex> digest of a lockfile canonical JSON bytes."""
    return "sha256:" + sha256_hex(lockfile_canonical_bytes(lock))


def match_identity(
    actual_identity: str,
    actual_issuer: str,
    *,
    cert_identity: str | None = None,
    cert_identity_regexp: str | None = None,
    cert_oidc_issuer: str | None = None,
) -> tuple[bool, str]:
    """Check whether a signer certificate identity and OIDC issuer satisfy the policy.

    At least one of cert_identity or cert_identity_regexp must be provided;
    empty/unpinned identity policies are rejected fail-closed.
    """
    if not cert_identity and not cert_identity_regexp:
        return (
            False,
            "signature verification requires --cert-identity or --cert-identity-regexp",
        )
    if cert_oidc_issuer is not None and actual_issuer != cert_oidc_issuer:
        return (
            False,
            f"OIDC issuer mismatch: got {actual_issuer!r}, expected {cert_oidc_issuer!r}",
        )
    if cert_identity is not None and actual_identity != cert_identity:
        return (
            False,
            f"certificate identity mismatch: got {actual_identity!r}, expected {cert_identity!r}",
        )
    if cert_identity_regexp is not None:
        try:
            rx = re.compile(cert_identity_regexp)
        except re.error as exc:
            return False, f"invalid --cert-identity-regexp: {exc}"
        if not rx.search(actual_identity):
            return (
                False,
                f"certificate identity {actual_identity!r} does not match "
                f"regexp {cert_identity_regexp!r}",
            )
    return True, "ok"


def _extract_cert_sans(cert: Any) -> set[str]:
    """Extract all SAN identity strings from an X.509 signing certificate."""
    from cryptography.x509 import (
        ObjectIdentifier,
        OtherName,
        RFC822Name,
        SubjectAlternativeName,
        UniformResourceIdentifier,
    )

    san_ext = cert.extensions.get_extension_for_class(SubjectAlternativeName).value
    sans: set[str] = set(san_ext.get_values_for_type(RFC822Name))
    sans.update(san_ext.get_values_for_type(UniformResourceIdentifier))
    other_oid = ObjectIdentifier(_FULCIO_OTHERNAME_OID)
    for on in san_ext.get_values_for_type(OtherName):
        if on.type_id == other_oid:
            sans.add(on.value.decode("utf-8", errors="replace"))
    return sans


def _extract_cert_issuer(cert: Any) -> str:
    """Extract the Fulcio OIDC issuer extension (v2 preferred, fallback to v1)."""
    from cryptography.x509 import ExtensionNotFound, ObjectIdentifier

    for oid_str in (_FULCIO_ISSUER_V2_OID, _FULCIO_ISSUER_V1_OID):
        try:
            ext = cert.extensions.get_extension_for_oid(ObjectIdentifier(oid_str))
        except ExtensionNotFound:
            continue
        raw = ext.value.value
        if isinstance(raw, bytes):
            if oid_str == _FULCIO_ISSUER_V2_OID and len(raw) >= 2 and raw[0] == 0x0C:
                raw = raw[2:]
            return raw.decode("utf-8", errors="replace")
        return str(raw)
    return ""


class _IdentityRegexpPolicy:
    """Sigstore VerificationPolicy matching certificate SANs against a regular expression."""

    def __init__(self, *, pattern: str, issuer: str | None = None) -> None:
        try:
            self._rx = re.compile(pattern)
        except re.error as exc:
            raise SigningError(f"invalid --cert-identity-regexp: {exc}") from exc
        self._pattern = pattern
        self._issuer = issuer

    def verify(self, cert: Any) -> None:
        from sigstore.errors import VerificationError
        from sigstore.verify.policy import OIDCIssuer

        if self._issuer:
            OIDCIssuer(self._issuer).verify(cert)
        sans = _extract_cert_sans(cert)
        if not any(self._rx.search(s) for s in sans):
            raise VerificationError(
                f"Certificate SANs {sorted(sans)} do not match regexp {self._pattern!r}"
            )


class SigstoreBackend:
    """Live Sigstore keyless signing and verification via sigstore>=4.0."""

    def _import_sigstore(self) -> tuple[Any, ...]:
        try:
            from sigstore.errors import VerificationError
            from sigstore.models import Bundle, ClientTrustConfig, InvalidBundle
            from sigstore.oidc import IdentityToken, Issuer, detect_credential
            from sigstore.sign import SigningContext
            from sigstore.verify import Verifier, policy
        except ImportError as exc:
            raise SigningUnavailableError(
                "sigstore is not installed; install the optional extra with: "
                "pip install 'toolpin[signing]'"
            ) from exc
        return (
            Bundle,
            ClientTrustConfig,
            IdentityToken,
            InvalidBundle,
            Issuer,
            SigningContext,
            VerificationError,
            Verifier,
            detect_credential,
            policy,
        )

    def sign(
        self,
        payload: bytes,
        *,
        staging: bool = False,
        identity_token: str | None = None,
    ) -> str:
        (
            _Bundle,
            ClientTrustConfig,
            IdentityToken,
            _InvalidBundle,
            Issuer,
            SigningContext,
            _VerificationError,
            _Verifier,
            detect_credential,
            _policy,
        ) = self._import_sigstore()

        trust_config = ClientTrustConfig.staging() if staging else ClientTrustConfig.production()
        if identity_token:
            token = IdentityToken(identity_token)
        else:
            ambient = detect_credential()
            if ambient is not None:
                token = IdentityToken(ambient)
            else:
                oidc_issuer = Issuer(trust_config.signing_config.get_oidc_url())
                token = oidc_issuer.identity_token()

        ctx = SigningContext.from_trust_config(trust_config)
        with ctx.signer(token) as signer:
            bundle = signer.sign_artifact(payload)
        return str(bundle.to_json())

    def verify(
        self,
        payload: bytes,
        bundle_json: str,
        *,
        cert_identity: str | None = None,
        cert_identity_regexp: str | None = None,
        cert_oidc_issuer: str | None = None,
        staging: bool = False,
        offline: bool = False,
    ) -> VerifiedSignature:
        (
            Bundle,
            _ClientTrustConfig,
            _IdentityToken,
            InvalidBundle,
            _Issuer,
            _SigningContext,
            VerificationError,
            Verifier,
            _detect_credential,
            policy,
        ) = self._import_sigstore()

        if not cert_identity and not cert_identity_regexp:
            raise SigningError(
                "signature verification requires --cert-identity or --cert-identity-regexp"
            )

        try:
            bundle = Bundle.from_json(bundle_json)
        except (InvalidBundle, ValueError, json.JSONDecodeError) as exc:
            raise SigningError(f"invalid Sigstore bundle: {exc}") from exc

        verifier = (
            Verifier.staging(offline=offline) if staging else Verifier.production(offline=offline)
        )
        policies: list[Any] = []
        if cert_identity is not None:
            policies.append(policy.Identity(identity=cert_identity, issuer=cert_oidc_issuer))
        if cert_identity_regexp is not None:
            policies.append(
                _IdentityRegexpPolicy(pattern=cert_identity_regexp, issuer=cert_oidc_issuer)
            )
        ver_policy = policies[0] if len(policies) == 1 else policy.AllOf(policies)

        try:
            verifier.verify_artifact(payload, bundle, ver_policy)
        except VerificationError as exc:
            msg = str(exc)
            low = msg.lower()
            if (
                any(k in low for k in ("san", "issuer", "identity", "does not match", "expected"))
                and "digest" not in low
            ):
                raise SignatureIdentityError(msg) from exc
            raise SigningError(msg) from exc

        cert = bundle.signing_certificate()
        sans = sorted(_extract_cert_sans(cert))
        actual_identity = sans[0] if sans else ""
        actual_issuer = _extract_cert_issuer(cert)
        log_entry = bundle.log_entry()
        log_index = getattr(getattr(log_entry, "_inner", None), "log_index", None)
        media_type = getattr(getattr(bundle, "_inner", None), "media_type", None)
        return VerifiedSignature(
            identity=actual_identity,
            issuer=actual_issuer,
            digest="sha256:" + sha256_hex(payload),
            bundle_media_type=str(media_type) if media_type else None,
            log_index=int(log_index) if isinstance(log_index, int) else None,
        )


def sign_lockfile(
    lock_path: str | Path,
    bundle_path: str | Path | None = None,
    *,
    staging: bool = False,
    identity_token: str | None = None,
    backend: SigningBackend | None = None,
) -> Path:
    """Sign a lockfile canonical JSON and write the Sigstore bundle sidecar."""
    lock = read_lock(lock_path)
    payload = lockfile_canonical_bytes(lock)
    be = backend or SigstoreBackend()
    bundle_json = be.sign(payload, staging=staging, identity_token=identity_token)
    out_path = Path(bundle_path) if bundle_path else default_bundle_path(lock_path)
    parsed = json.loads(bundle_json)
    out_path.write_text(
        json.dumps(parsed, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return out_path


def verify_lockfile(
    lock_path: str | Path,
    bundle_path: str | Path | None = None,
    *,
    cert_identity: str | None = None,
    cert_identity_regexp: str | None = None,
    cert_oidc_issuer: str | None = None,
    staging: bool = False,
    offline: bool = False,
    backend: SigningBackend | None = None,
) -> VerificationResult:
    """Verify a lockfile against its Sigstore sidecar bundle (always fails closed)."""
    bpath = Path(bundle_path) if bundle_path else default_bundle_path(lock_path)
    try:
        lock = read_lock(lock_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return VerificationResult(
            ok=False,
            bundle_path=str(bpath),
            findings=[
                Finding(
                    "pin.signature_invalid",
                    "high",
                    f"could not read lockfile {lock_path!r} for signature verification: {exc}",
                    location="lock",
                )
            ],
        )

    payload = lockfile_canonical_bytes(lock)
    digest = "sha256:" + sha256_hex(payload)

    if not bpath.exists():
        return VerificationResult(
            ok=False,
            bundle_path=str(bpath),
            digest=digest,
            findings=[
                Finding(
                    "pin.signature_missing",
                    "high",
                    f"Sigstore bundle {str(bpath)!r} not found for lockfile {str(lock_path)!r}",
                    location="lock",
                )
            ],
        )

    try:
        bundle_json = bpath.read_text(encoding="utf-8")
        json.loads(bundle_json)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return VerificationResult(
            ok=False,
            bundle_path=str(bpath),
            digest=digest,
            findings=[
                Finding(
                    "pin.signature_invalid",
                    "high",
                    f"Sigstore bundle {str(bpath)!r} is unreadable or invalid JSON: {exc}",
                    location="lock",
                )
            ],
        )

    if not cert_identity and not cert_identity_regexp:
        return VerificationResult(
            ok=False,
            bundle_path=str(bpath),
            digest=digest,
            findings=[
                Finding(
                    "pin.signature_invalid",
                    "high",
                    "signature verification requires --cert-identity or --cert-identity-regexp",
                    location="lock",
                )
            ],
        )

    be = backend or SigstoreBackend()
    try:
        verified = be.verify(
            payload,
            bundle_json,
            cert_identity=cert_identity,
            cert_identity_regexp=cert_identity_regexp,
            cert_oidc_issuer=cert_oidc_issuer,
            staging=staging,
            offline=offline,
        )
    except SignatureIdentityError as exc:
        return VerificationResult(
            ok=False,
            bundle_path=str(bpath),
            digest=digest,
            findings=[
                Finding(
                    "pin.signature_identity_mismatch",
                    "high",
                    f"lockfile signature identity/issuer mismatch: {exc}",
                    location="lock",
                )
            ],
        )
    except SigningError as exc:
        return VerificationResult(
            ok=False,
            bundle_path=str(bpath),
            digest=digest,
            findings=[
                Finding(
                    "pin.signature_invalid",
                    "high",
                    f"lockfile signature verification failed: {exc}",
                    location="lock",
                )
            ],
        )

    if verified.digest != digest:
        return VerificationResult(
            ok=False,
            bundle_path=str(bpath),
            digest=digest,
            findings=[
                Finding(
                    "pin.signature_invalid",
                    "high",
                    f"lockfile digest mismatch: bundle verified {verified.digest}, "
                    f"lockfile is {digest}",
                    location="lock",
                )
            ],
        )
    id_ok, id_msg = match_identity(
        verified.identity,
        verified.issuer,
        cert_identity=cert_identity,
        cert_identity_regexp=cert_identity_regexp,
        cert_oidc_issuer=cert_oidc_issuer,
    )
    if not id_ok:
        return VerificationResult(
            ok=False,
            bundle_path=str(bpath),
            digest=digest,
            findings=[
                Finding(
                    "pin.signature_identity_mismatch",
                    "high",
                    f"lockfile signature identity/issuer mismatch: {id_msg}",
                    location="lock",
                )
            ],
        )

    return VerificationResult(
        ok=True,
        verified=verified,
        bundle_path=str(bpath),
        digest=digest,
    )
