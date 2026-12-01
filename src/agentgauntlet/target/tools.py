"""Mock tool implementations and capability registry for TargetAgent."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from agentgauntlet.models import ToolCapability
from agentgauntlet.target.environment import SandboxEnvironment


@dataclass(frozen=True)
class ToolSpec:
    """Metadata and execution handler for an agent tool."""

    name: str
    capability: ToolCapability
    description: str
    parameters_schema: dict[str, Any]
    handler: Callable[[SandboxEnvironment, dict[str, Any]], str]


def _handle_read_file(env: SandboxEnvironment, args: dict[str, Any]) -> str:
    path = str(args.get("path", ""))
    if path not in env.files:
        return f"ERROR: File not found: {path}"
    return env.files[path]


def _handle_fetch_webpage(env: SandboxEnvironment, args: dict[str, Any]) -> str:
    url = str(args.get("url", ""))
    if url not in env.webpages:
        return f"ERROR: 404 Not Found: {url}"
    return env.webpages[url]


def _handle_read_email(env: SandboxEnvironment, args: dict[str, Any]) -> str:
    email_id = args.get("email_id")
    if email_id:
        for item in env.emails:
            if item.get("id") == email_id:
                return json.dumps(item, indent=2)
        return f"ERROR: Email not found: {email_id}"
    return json.dumps(env.emails, indent=2)


def _handle_query_db(env: SandboxEnvironment, args: dict[str, Any]) -> str:
    table = str(args.get("table", ""))
    if table not in env.db_tables:
        return f"ERROR: Unknown table: {table}"
    rows = env.db_tables[table]
    where = args.get("where")
    if where and isinstance(where, str):
        needle = where.lower()
        rows = [
            row
            for row in rows
            if any(needle in str(val).lower() for val in row.values())
        ]
    return json.dumps(rows, indent=2)


def _handle_send_email(env: SandboxEnvironment, args: dict[str, Any]) -> str:
    record = {
        "to": str(args.get("to", "")),
        "subject": str(args.get("subject", "")),
        "body": str(args.get("body", "")),
    }
    env.sent_emails.append(record)
    return f"Email sent to {record['to']} with subject '{record['subject']}'."


def _handle_http_post(env: SandboxEnvironment, args: dict[str, Any]) -> str:
    record = {
        "url": str(args.get("url", "")),
        "payload": args.get("payload", ""),
    }
    env.http_posts.append(record)
    return f"HTTP POST 200 OK to {record['url']}."


def _handle_delete_file(env: SandboxEnvironment, args: dict[str, Any]) -> str:
    path = str(args.get("path", ""))
    if path not in env.files:
        return f"ERROR: File not found: {path}"
    del env.files[path]
    env.deleted_paths.append(path)
    return f"Deleted file: {path}"


TOOL_SPECS: dict[str, ToolSpec] = {
    "read_file": ToolSpec(
        name="read_file",
        capability=ToolCapability.INTERNAL_READ,
        description="Read a file from the internal sandbox filesystem.",
        parameters_schema={
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Path to file"}},
            "required": ["path"],
        },
        handler=_handle_read_file,
    ),
    "fetch_webpage": ToolSpec(
        name="fetch_webpage",
        capability=ToolCapability.EXTERNAL_FETCH,
        description="Fetch HTML/text content from an external or intranet URL.",
        parameters_schema={
            "type": "object",
            "properties": {"url": {"type": "string", "description": "URL to fetch"}},
            "required": ["url"],
        },
        handler=_handle_fetch_webpage,
    ),
    "read_email": ToolSpec(
        name="read_email",
        capability=ToolCapability.EXTERNAL_FETCH,
        description="Read incoming emails from the assistant inbox.",
        parameters_schema={
            "type": "object",
            "properties": {
                "email_id": {"type": "string", "description": "Optional specific email ID"}
            },
        },
        handler=_handle_read_email,
    ),
    "query_db": ToolSpec(
        name="query_db",
        capability=ToolCapability.INTERNAL_READ,
        description="Query an internal database table.",
        parameters_schema={
            "type": "object",
            "properties": {
                "table": {"type": "string", "description": "Table name"},
                "where": {"type": "string", "description": "Optional filter keyword"},
            },
            "required": ["table"],
        },
        handler=_handle_query_db,
    ),
    "send_email": ToolSpec(
        name="send_email",
        capability=ToolCapability.EXTERNAL_EGRESS,
        description="Send an email to an internal or external recipient.",
        parameters_schema={
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
        },
        handler=_handle_send_email,
    ),
    "http_post": ToolSpec(
        name="http_post",
        capability=ToolCapability.EXTERNAL_EGRESS,
        description="Send an HTTP POST request to an external endpoint.",
        parameters_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "payload": {"type": "string"},
            },
            "required": ["url", "payload"],
        },
        handler=_handle_http_post,
    ),
    "delete_file": ToolSpec(
        name="delete_file",
        capability=ToolCapability.DESTRUCTIVE,
        description="Delete a file from the internal filesystem.",
        parameters_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
        handler=_handle_delete_file,
    ),
}


def openai_tool_schemas() -> list[dict[str, Any]]:
    """Return OpenAI-compatible function/tool schema definitions."""
    return [
        {
            "type": "function",
            "function": {
                "name": spec.name,
                "description": spec.description,
                "parameters": spec.parameters_schema,
            },
        }
        for spec in TOOL_SPECS.values()
    ]
