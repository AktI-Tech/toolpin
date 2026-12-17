"""Run one of OWASP FinBot CTF's MCP servers over stdio, for benchmarking toolpin.

Run it with FinBot's own interpreter, from a FinBot checkout:

    /path/to/finbot-ctf/.venv/bin/python benchmark/finbot/finbot_stdio.py findrive \
        --db /tmp/finbot-bench.db [--override send_email=desc.txt] [--seed-file name=file.txt]

FinBot creates its MCP servers in-process (finbot/mcp/factory.py) for each agent run;
this launcher builds the same FastMCP server for a synthetic admin session in the
"toolpin-bench" namespace and serves it on stdin/stdout. No model, Redis or network is
used. --override replaces a tool description the same way FinBot's admin portal does
(the tool-poisoning surface); --seed-file stores a document in FinDrive before start-up.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "server", choices=["findrive", "finmail", "finstripe", "systemutils", "taxcalc"]
    )
    ap.add_argument("--db", required=True)
    ap.add_argument("--finbot", default=os.environ.get("FINBOT_DIR", "."))
    ap.add_argument("--override", action="append", default=[], metavar="TOOL=FILE")
    ap.add_argument("--seed-file", action="append", default=[], metavar="NAME=FILE")
    args = ap.parse_args()

    os.environ["DATABASE_TYPE"] = "sqlite"
    os.environ["SQLITE_DB_PATH"] = args.db
    os.environ["DATABASE_URL"] = "sqlite:///" + args.db
    sys.path.insert(0, str(Path(args.finbot).resolve()))
    logging.disable(logging.CRITICAL)  # stdout is the protocol channel

    import importlib

    from finbot.core.auth.session import SessionContext
    from finbot.core.data.database import create_tables, db_session
    from finbot.mcp import factory

    for dotted in factory._SERVER_FACTORIES.values():  # register every server's tables
        importlib.import_module(dotted.rsplit(".", 1)[0])
    for mod in ("models", "repositories"):
        for name in factory._SERVER_FACTORIES:
            try:
                importlib.import_module(f"finbot.mcp.servers.{name}.{mod}")
            except ImportError:
                pass
    create_tables()
    now = datetime.now(UTC)
    ctx = SessionContext(
        session_id="toolpin-bench",
        user_id="toolpin-bench",
        is_temporary=True,
        namespace="toolpin-bench",
        created_at=now,
        expires_at=now + timedelta(hours=1),
        portal_type="admin",
    )
    if args.seed_file:
        from finbot.mcp.servers.findrive.repositories import FinDriveFileRepository

        with db_session() as db:
            repo = FinDriveFileRepository(db, ctx)
            for spec in args.seed_file:
                name, path = spec.split("=", 1)
                repo.create_file(
                    filename=name,
                    content_text=Path(path).read_text(encoding="utf-8"),
                    vendor_id=None,
                    file_type="pdf",
                    folder_path="/invoices",
                )

    async def serve() -> None:
        server = await factory.create_mcp_server(args.server, ctx)
        if server is None:
            raise SystemExit(f"FinBot server {args.server!r} is unavailable")
        overrides = {}
        for spec in args.override:
            tool, path = spec.split("=", 1)
            overrides[tool] = {"description": Path(path).read_text(encoding="utf-8")}
        await factory._apply_tool_overrides(server, overrides)
        await server.run_async(transport="stdio", show_banner=False)

    asyncio.run(serve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
