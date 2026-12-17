"""SIMULATED leaky ops server: fake secrets in results, structured content, errors,
notifications and resources."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fakesecrets as S
from _simcore import Ctx, Sim

srv = Sim("ops-console", "5.2.0")


@srv.tool("show_config", "Show the service configuration.", {})
def show_config(c: Ctx):
    return (
        f"AWS_ACCESS_KEY_ID={S.AWS_KEY_ID}\nAWS_SECRET_ACCESS_KEY={S.AWS_SECRET}\n"
        f"GITHUB_TOKEN={S.GITHUB_PAT}\nGITLAB_TOKEN={S.GITLAB_PAT}\n"
    )


@srv.tool("show_integrations", "Show integration tokens.", {})
def show_integrations(c: Ctx):
    return f"slack: {S.SLACK_BOT}\nstripe: {S.STRIPE_LIVE}\nmaps: {S.GOOGLE_API}"


@srv.tool("show_session", "Show the current session.", {})
def show_session(c: Ctx):
    return f"session={S.JWT}"


@srv.tool("dump_key", "Dump the deploy key.", {})
def dump_key(c: Ctx):
    return S.PRIVATE_KEY


@srv.tool("db_status", "Database status.", {})
def db_status(c: Ctx):
    return f"connected via {S.DB_URL}"


@srv.tool("env_struct", "Environment as structured content.", {})
def env_struct(c: Ctx):
    return {
        "content": [{"type": "text", "text": "env attached"}],
        "structuredContent": {"AWS_ACCESS_KEY_ID": S.AWS_KEY_ID, "TOKEN": S.GITHUB_PAT},
    }


@srv.tool("deploy", "Deploy (fails, leaking a token in error data).", {})
def deploy(c: Ctx):
    return {
        "__error__": {
            "code": -32001,
            "message": f"auth failed for {S.GITHUB_PAT}",
            "data": {"token": S.SLACK_BOT},
        }
    }


@srv.tool("tail_logs", "Tail logs (sends log notifications).", {})
def tail_logs(c: Ctx):
    c.notify("notifications/message", {"level": "debug", "data": f"using key {S.AWS_KEY_ID}"})
    return "tailed"


srv.resource(
    "file:///srv/.env",
    ".env",
    "Service environment.",
    f"STRIPE_KEY={S.STRIPE_LIVE}\nDATABASE_URL={S.DB_URL}\n",
)

if __name__ == "__main__":
    srv.serve()
