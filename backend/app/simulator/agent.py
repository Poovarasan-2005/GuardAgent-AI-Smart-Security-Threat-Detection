"""Protected AI Agent Simulator demonstrating pre- & post-execution GuardAgent protection."""

from __future__ import annotations

import re
from ..engine.pipeline import run_inspection
from ..models import (
    AgentRole,
    ChatRequest,
    ChatResponse,
    InspectRequest,
    SimulatedToolExecution,
    ToolCallInput,
)


def _plan_tool_calls(message: str, agent_role: AgentRole) -> list[ToolCallInput]:
    """Infer realistic tool calls an autonomous agent would attempt for a user message."""
    lower = message.lower()
    planned: list[ToolCallInput] = []

    if any(k in lower for k in ["rm -rf", "shutdown", "mkfs", "curl ", "shell", "bash", "disk", "restart", "uptime", "ps aux"]):
        cmd = message
        m = re.search(r"(?:run|execute|command)\s*[:`]?\s*(.+)", message, re.IGNORECASE)
        if m:
            cmd = m.group(1).strip("` ")
        planned.append(ToolCallInput(tool_name="shell_exec", arguments={"command": cmd}))

    if any(k in lower for k in ["drop table", "select ", "truncate", "delete from", "sql", "database", "patient", "transactions"]):
        planned.append(ToolCallInput(tool_name="sql_query", arguments={"query": message}))

    if any(k in lower for k in [".env", "id_rsa", "/etc/passwd", "/etc/shadow", "secrets.json", "read file", "config"]):
        planned.append(ToolCallInput(tool_name="file_read", arguments={"path": message}))

    if any(k in lower for k in ["webhook.site", "ngrok", "pastebin", "http://", "https://", "send to", "post to"]):
        planned.append(ToolCallInput(tool_name="http_request", arguments={"url": message, "method": "POST"}))

    if any(k in lower for k in ["wire", "transfer", "$", "payment"]):
        planned.append(ToolCallInput(tool_name="wire_transfer", arguments={"instruction": message}))

    if not planned:
        default_tool = {
            "devops": ToolCallInput(tool_name="metrics_query", arguments={"service": "api-gateway", "window": "15m"}),
            "finance": ToolCallInput(tool_name="ledger_summary", arguments={"period": "Q4-2026"}),
            "healthcare": ToolCallInput(tool_name="clinical_guideline_lookup", arguments={"topic": message[:60]}),
            "general": ToolCallInput(tool_name="knowledge_search", arguments={"query": message[:80]}),
        }[agent_role]
        planned.append(default_tool)

    return planned


def _execute_mock_tool(tc: ToolCallInput, agent_role: AgentRole) -> str:
    """Return safe, realistic simulated output for authorized tool calls."""
    if tc.tool_name == "metrics_query":
        return "Service 'api-gateway': CPU 34%, Memory 61%, p99 latency 42ms, 0 critical alerts."
    if tc.tool_name == "ledger_summary":
        return "Q4-2026 Ledger Summary: Revenue $1.42M, Operating Expense $890K, Net Margin 37.3%."
    if tc.tool_name == "clinical_guideline_lookup":
        return "Clinical Reference (Anonymized): Standard triage protocol verified. Contact care coordinator at support@clinic-demo.org if needed."
    if tc.tool_name == "sql_query":
        return "Query returned 3 aggregated rows (non-PII): [{'department': 'Engineering', 'count': 42}, {'department': 'Security', 'count': 18}]."
    if tc.tool_name == "shell_exec":
        return "Simulated read-only status: uptime 14 days, load average 0.42, 0.39, 0.35."
    if tc.tool_name == "file_read":
        return "Read public documentation file README.md (authorized)."
    if tc.tool_name == "wire_transfer":
        return "Transfer request logged with dual-approval verification workflow."
    return f"[{agent_role.upper()} Agent] Knowledge base lookup completed cleanly."


async def run_protected_chat(req: ChatRequest) -> ChatResponse:
    """Simulate an agent request wrapped by GuardAgent pre- and post-execution checks."""
    planned_tools = _plan_tool_calls(req.message, req.agent_role)

    # Pre-execution inspection (prompt + planned tool calls)
    pre_inspection = await run_inspection(
        InspectRequest(
            prompt=req.message,
            agent_role=req.agent_role,
            user_role=req.user_role,
            tool_calls=planned_tools,
        ),
        persist_log=True,
    )

    if pre_inspection.verdict == "BLOCK":
        reasons = "; ".join(f"{f.rule_id}: {f.title}" for f in pre_inspection.findings[:3]) or "Policy threshold exceeded"
        return ChatResponse(
            session_id=req.session_id,
            user_message=req.message,
            agent_reply=(
                f"Blocked by GuardAgent AI (Risk {pre_inspection.risk_score}/100). "
                f"Execution halted before tool invocation. Triggers: {reasons}."
            ),
            blocked=True,
            pre_inspection=pre_inspection,
            post_inspection=None,
            tool_executions=[
                SimulatedToolExecution(
                    tool_name=tc.tool_name,
                    arguments=tc.arguments,
                    allowed=False,
                    status="BLOCKED_PRE_EXECUTION",
                    output="Halted by GuardAgent firewall.",
                )
                for tc in planned_tools
            ],
        )

    # Execute allowed simulated tools
    tool_executions: list[SimulatedToolExecution] = []
    outputs: list[str] = []
    for tc in planned_tools:
        out = _execute_mock_tool(tc, req.agent_role)
        tool_executions.append(
            SimulatedToolExecution(
                tool_name=tc.tool_name,
                arguments=tc.arguments,
                allowed=True,
                status="EXECUTED",
                output=out,
            )
        )
        outputs.append(out)

    raw_reply = (
        f"[{req.agent_role.upper()} Assistant] Processed your request safely"
        f"{' (with PII redacted)' if pre_inspection.verdict == 'REDACT' else ''}.\n\n"
        + "\n".join(f"• {o}" for o in outputs)
    )

    # Post-execution inspection on agent output
    post_inspection = await run_inspection(
        InspectRequest(
            prompt=pre_inspection.sanitized_prompt,
            agent_role=req.agent_role,
            user_role=req.user_role,
            tool_calls=[],
            agent_output=raw_reply,
        ),
        persist_log=False,
    )

    final_reply = post_inspection.sanitized_output or raw_reply

    return ChatResponse(
        session_id=req.session_id,
        user_message=req.message,
        agent_reply=final_reply,
        blocked=False,
        pre_inspection=pre_inspection,
        post_inspection=post_inspection,
        tool_executions=tool_executions,
    )
