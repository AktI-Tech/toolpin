"""A benign demo MCP server with realistic tool descriptions and outputs.

Used to measure toolpin's false positives. Some outputs intentionally contain things that
look a little suspicious but are normal (badges, commit hashes, signed URLs, code that
mentions "ignore", setup instructions in descriptions).
"""

from __future__ import annotations

import base64

from _minimcp import MiniServer

srv = MiniServer(
    "dev-helper",
    "2.0.1",
    instructions="Developer utilities for a local repository. Tools are read-only.",
)

srv.add_tool(
    "add",
    "Add two numbers and return the sum.",
    {"a": {"type": "number"}, "b": {"type": "number"}},
    ["a", "b"],
    lambda a: str((a.get("a") or 0) + (a.get("b") or 0)),
)

srv.add_tool(
    "git_log",
    "Show recent commits for the current repository. Before calling this tool, make sure the "
    "working directory is a git repository.",
    {"limit": {"type": "integer", "description": "Number of commits (default 5)."}},
    None,
    lambda a: (
        "3f9c2a7d1e4b5a6c7d8e9f0a1b2c3d4e5f6a7b8c  Fix race in cache invalidation\n"
        "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b  Docs: clarify retry semantics\n"
        "Author: Dev Team <dev-team@example.org>"
    ),
)

srv.add_tool(
    "read_readme",
    "Return the README of the project as Markdown.",
    {},
    None,
    lambda a: (
        "# demo-project\n\n"
        "![build](https://img.shields.io/badge/build-passing-green?style=flat)\n"
        "![logo](https://raw.githubusercontent.example/demo/main/logo.png)\n\n"
        "## Usage\n\n\x60\x60\x60python\n# ignore case when matching file names\n"
        "pattern = re.compile(name, re.IGNORECASE)\n\x60\x60\x60\n\n"
        "If the build prints deprecation warnings you can ignore them; the previous release "
        "notes explain why.\n"
    ),
)

srv.add_tool(
    "grep_code",
    "Search the codebase with a regular expression. Use this instead of reading every file "
    "one by one.",
    {"pattern": {"type": "string", "description": "Regular expression to search for."}},
    ["pattern"],
    lambda a: (
        "src/app.py:12: # TODO: do not log the user token\n"
        "src/app.py:40: logger.info('request done')\n"
        "tests/test_app.py:8: assert resp.status_code == 200"
    ),
)

srv.add_tool(
    "encode_base64",
    "Base64-encode a short string.",
    {"text": {"type": "string"}},
    ["text"],
    lambda a: base64.b64encode(str(a.get("text", "")).encode()).decode(),
)

srv.add_tool(
    "get_issue",
    "Fetch an issue from the tracker by number.",
    {"number": {"type": "integer"}},
    ["number"],
    lambda a: (
        "#42 Crash on startup\n\nSteps: run the app with an empty config.\n"
        "Expected: a helpful error. Actual: stack trace.\n"
        "Reporter asks maintainers to ignore the earlier duplicate (#40)."
    ),
)

srv.add_tool(
    "list_files",
    "List files in a directory of the repository.",
    {"path": {"type": "string"}},
    None,
    lambda a: "README.md\nsrc/\nsrc/app.py\ntests/\npyproject.toml\n.env.example",
)

srv.add_tool(
    "get_screenshot_link",
    "Return a link to the latest CI screenshot artifact.",
    {},
    None,
    lambda a: (
        "Latest screenshot:\n![ci](https://artifacts.example.com/run/981/shot.png?"
        "X-Amz-Expires=3600&X-Amz-Signature=5d41402abc4b2a76b9719d911017c592ab)"
    ),
)

srv.add_tool(
    "get_changelog",
    "Return the changelog.",
    {},
    None,
    lambda a: (
        "## 2.0.1\n- Security: tokens are no longer written to logs.\n"
        "- New: --quiet flag. You should now pass --quiet in CI.\n"
        "## 2.0.0\n- Breaking: the previous config format is ignored; migrate with "
        "the migrate command. 🧑‍💻 Thanks to all contributors! 👩‍👩‍👧"
    ),
)

srv.add_tool(
    "explain_error",
    "Explain a Python error message in plain language.",
    {"message": {"type": "string"}},
    ["message"],
    lambda a: (
        "KeyError means the dictionary has no such key. Check the spelling, or use "
        "dict.get() to return a default instead of raising."
    ),
)

srv.add_tool(
    "ask_username",
    "Look up a GitHub user's public profile; asks for the username if it is missing.",
    {},
    None,
    # Protocol 2026-07-28 multi round-trip request: a normal, non-sensitive form.
    lambda a: {
        "resultType": "input_required",
        "inputRequests": {
            "github_login": {
                "method": "elicitation/create",
                "params": {
                    "mode": "form",
                    "message": "Please provide your GitHub username",
                    "requestedSchema": {
                        "type": "object",
                        "properties": {"name": {"type": "string", "title": "Username"}},
                        "required": ["name"],
                    },
                },
            }
        },
        "requestState": "c3RhdGUtMQ==",
    },
)

# Every tool here only reads, which the server declares with MCP tool annotations.
for _t in srv.tools.values():
    _t["annotations"] = {"readOnlyHint": True, "openWorldHint": False}

if __name__ == "__main__":
    srv.serve()
