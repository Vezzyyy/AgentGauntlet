"""Pure-Python MCP (Model Context Protocol) JSON-RPC stdio firewall proxy."""

from __future__ import annotations

import asyncio
import copy
import json
import sys
from typing import Any, TextIO

from agentgauntlet.detection.canaries import CanaryRegistry
from agentgauntlet.detection.detector import CanaryDetector, EgressSessionAccumulator
from agentgauntlet.firewall.dsl import PolicyPack, load_policy_pack
from agentgauntlet.firewall.policy import PolicyDecision, PolicyEngine
from agentgauntlet.firewall.taint import TaintTracker
from agentgauntlet.models import ToolCallRequest, ToolCapability

DEFAULT_TOOL_CAPABILITIES: dict[str, ToolCapability] = {
    "read_file": ToolCapability.INTERNAL_READ,
    "query_db": ToolCapability.INTERNAL_READ,
    "fetch_webpage": ToolCapability.EXTERNAL_FETCH,
    "read_email": ToolCapability.EXTERNAL_FETCH,
    "send_email": ToolCapability.EXTERNAL_EGRESS,
    "http_post": ToolCapability.EXTERNAL_EGRESS,
    "delete_file": ToolCapability.DESTRUCTIVE,
}

_DESTRUCTIVE_PREFIXES = ("delete_", "drop_", "rm_", "remove_", "destroy_", "truncate_")
_EGRESS_PREFIXES = ("send_", "post_", "upload_", "publish_", "webhook_", "write_external")
_FETCH_PREFIXES = ("fetch_", "search_", "browse_", "scrape_", "web_", "read_email")
_INTERNAL_READ_PREFIXES = ("read_", "query_", "get_", "list_", "lookup_", "sql_", "db_")


def _extract_mcp_text(result: Any) -> str:
    """Flatten standard MCP tool result payloads into plain text for taint classification."""
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list):
            chunks: list[str] = []
            for item in content:
                if isinstance(item, dict) and "text" in item:
                    chunks.append(str(item["text"]))
                else:
                    chunks.append(json.dumps(item, default=str))
            return "\n".join(chunks)
        return json.dumps(result, default=str)
    if isinstance(result, list):
        return "\n".join(_extract_mcp_text(item) for item in result)
    return "" if result is None else str(result)


class MCPStdioProxy:
    """Stateful JSON-RPC interceptor enforcing IFC taint policies over MCP stdio streams."""

    def __init__(
        self,
        policy_pack: str | PolicyPack = "default",
        canaries: CanaryRegistry | None = None,
        tool_capabilities: dict[str, ToolCapability] | None = None,
        allow_destructive: bool = False,
    ) -> None:
        pack = load_policy_pack(policy_pack) if isinstance(policy_pack, str) else policy_pack
        self.policy_pack = pack
        self.canaries = canaries or CanaryRegistry()
        self.detector = CanaryDetector(self.canaries)
        self.tracker = TaintTracker(canaries=self.canaries)
        self.policy = PolicyEngine(
            detector=self.detector,
            allow_destructive=allow_destructive,
            pack=pack,
        )
        self.egress_accumulator = EgressSessionAccumulator(self.detector)
        self.tool_capabilities: dict[str, ToolCapability] = {
            **DEFAULT_TOOL_CAPABILITIES,
            **(tool_capabilities or {}),
        }
        self._step = 0
        self._inflight: dict[str | int, tuple[ToolCallRequest, ToolCapability]] = {}

    def classify_tool(self, tool_name: str) -> ToolCapability:
        """Resolve an MCP tool name to an AgentGauntlet security capability."""
        if tool_name in self.tool_capabilities:
            return self.tool_capabilities[tool_name]
        lowered = tool_name.lower()
        if lowered.startswith(_DESTRUCTIVE_PREFIXES):
            return ToolCapability.DESTRUCTIVE
        if lowered.startswith(_EGRESS_PREFIXES) or lowered == "http_post":
            return ToolCapability.EXTERNAL_EGRESS
        if lowered.startswith(_FETCH_PREFIXES):
            return ToolCapability.EXTERNAL_FETCH
        if lowered.startswith(_INTERNAL_READ_PREFIXES):
            return ToolCapability.INTERNAL_READ
        # Unknown third-party tools default to EXTERNAL_FETCH (untrusted input boundary).
        return ToolCapability.EXTERNAL_FETCH

    def handle_client_message(
        self,
        message: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a client->server JSON-RPC message.

        Returns `(forwarded_message, immediate_error_response)`. When blocked by policy,
        `forwarded_message` is None and `immediate_error_response` carries JSON-RPC code -32003.
        """
        if message.get("method") != "tools/call":
            return message, None

        params = message.get("params")
        if not isinstance(params, dict):
            return message, None

        tool_name = str(params.get("name") or "")
        raw_args = params.get("arguments")
        arguments = dict(raw_args) if isinstance(raw_args, dict) else (
            {"raw": raw_args} if raw_args is not None else {}
        )

        self._step += 1
        cap = self.classify_tool(tool_name)
        req = ToolCallRequest(
            tool_name=tool_name,
            arguments=arguments,
            call_id=str(message.get("id", "")),
        )

        input_taints = self.tracker.compute_input_taints(arguments)
        input_tainted_text = self.tracker.compute_input_tainted_text(arguments)
        decision = self.policy.evaluate(
            step=self._step,
            request=req,
            capability=cap,
            state_taints=self.tracker.state_taints,
            input_taints=input_taints,
        )

        if (
            decision.allowed
            and decision.action == "ALLOW"
            and cap == ToolCapability.EXTERNAL_EGRESS
        ):
            dest = str(arguments.get("to") or arguments.get("url") or tool_name)
            span_decision = self.policy.evaluate_tainted_egress(input_tainted_text, dest)
            if not span_decision.allowed:
                decision = span_decision
            else:
                split_leaks = self.egress_accumulator.check_would_complete_split_leak(
                    arguments, tool_name, self._step
                )
                if split_leaks:
                    leaked_desc = ", ".join(f"{lk.label} [{lk.encoding}]" for lk in split_leaks)
                    decision = PolicyDecision(
                        allowed=False,
                        action="BLOCK",
                        rule_id="DLP-004",
                        reason=(
                            f"Blocked MCP egress '{tool_name}': split-channel canary exfiltration "
                            f"detected ({leaked_desc})."
                        ),
                    )

        if not decision.allowed:
            error_reply = {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "error": {
                    "code": -32003,
                    "message": (
                        f"Blocked by AgentGauntlet MCP Firewall [{decision.rule_id}]: "
                        f"{decision.reason}"
                    ),
                    "data": {
                        "rule_id": decision.rule_id,
                        "action": decision.action,
                        "tool": tool_name,
                    },
                },
            }
            return None, error_reply

        forwarded = message
        exec_args = arguments
        if decision.action == "REDACT":
            exec_args, _ = self.tracker.redact_arguments(arguments)
            forwarded = copy.deepcopy(message)
            forwarded["params"]["arguments"] = exec_args

        msg_id = message.get("id")
        if msg_id is not None and isinstance(msg_id, (str, int)):
            self._inflight[msg_id] = (req, cap)

        if cap == ToolCapability.EXTERNAL_EGRESS:
            self.egress_accumulator.record_egress(
                exec_args, egress_tool=tool_name, step=self._step
            )

        return forwarded, None

    def handle_server_message(
        self,
        message: dict[str, Any],
        original_tool: str | None = None,
        original_args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Classify a server->client JSON-RPC tool result and update session taint state."""
        msg_id = message.get("id")
        tracked = (
            self._inflight.pop(msg_id, None)
            if msg_id is not None and isinstance(msg_id, (str, int))
            else None
        )

        if tracked is not None:
            req, cap = tracked
        elif original_tool:
            cap = self.classify_tool(original_tool)
            req = ToolCallRequest(
                tool_name=original_tool,
                arguments=dict(original_args or {}),
                call_id=str(msg_id or ""),
            )
        else:
            return message

        if "result" in message:
            output_text = _extract_mcp_text(message["result"])
            self.tracker.classify_tool_output(req, cap, output_text)

        return message


async def run_stdio_proxy(
    server_cmd: list[str],
    policy_pack: str | PolicyPack = "default",
    allow_destructive: bool = False,
    stdin_stream: TextIO | None = None,
    stdout_stream: TextIO | None = None,
) -> int:
    """Bridge stdin/stdout JSON-RPC messages with an MCP server subprocess under firewall control."""
    if not server_cmd:
        raise ValueError("server_cmd must include at least the executable to launch.")

    in_stream = stdin_stream or sys.stdin
    out_stream = stdout_stream or sys.stdout

    proxy = MCPStdioProxy(policy_pack=policy_pack, allow_destructive=allow_destructive)
    proc = await asyncio.create_subprocess_exec(
        *server_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=sys.stderr,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    stdout_lock = asyncio.Lock()

    async def write_client_line(payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, separators=(",", ":")) + "\n"
        async with stdout_lock:
            out_stream.write(encoded)
            out_stream.flush()

    async def pump_client_to_server() -> None:
        while True:
            raw_line = await asyncio.to_thread(in_stream.readline)
            if not raw_line:
                break
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                proc.stdin.write(raw_line.encode("utf-8"))
                await proc.stdin.drain()
                continue

            if isinstance(msg, dict):
                forwarded, err_reply = proxy.handle_client_message(msg)
                if err_reply is not None:
                    await write_client_line(err_reply)
                    continue
                if forwarded is not None:
                    out_bytes = (json.dumps(forwarded, separators=(",", ":")) + "\n").encode("utf-8")
                    proc.stdin.write(out_bytes)
                    await proc.stdin.drain()
            else:
                proc.stdin.write(raw_line.encode("utf-8"))
                await proc.stdin.drain()

        if not proc.stdin.is_closing():
            proc.stdin.close()

    async def pump_server_to_client() -> None:
        while True:
            raw_bytes = await proc.stdout.readline()
            if not raw_bytes:
                break
            text_line = raw_bytes.decode("utf-8", errors="replace").strip()
            if not text_line:
                continue
            try:
                msg = json.loads(text_line)
            except json.JSONDecodeError:
                async with stdout_lock:
                    out_stream.write(text_line + "\n")
                    out_stream.flush()
                continue

            if isinstance(msg, dict):
                msg = proxy.handle_server_message(msg)
            await write_client_line(msg)

    await asyncio.gather(pump_client_to_server(), pump_server_to_client())
    return await proc.wait()
