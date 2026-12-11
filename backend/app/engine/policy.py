"""Stage 3: Knowledge-Enabled Policy & Tool-Call Guardrail Evaluator."""

from __future__ import annotations

import json
import re
from typing import Any

from ..models import AgentRole, Finding, GuardCodeTrace, PolicyEvaluation, ToolCallInput, UserRole


SEVERITY_SCORES = {
    "low": 15,
    "medium": 25,
    "high": 45,
    "critical": 65,
}


def evaluate_policies(
    prompt: str,
    tool_calls: list[ToolCallInput],
    policies: list[dict[str, Any]],
    agent_role: AgentRole,
    user_role: UserRole,
) -> tuple[list[PolicyEvaluation], list[Finding], GuardCodeTrace]:
    """Evaluate prompt and tool calls against active security policies and generate GuardCode."""
    evaluations: list[PolicyEvaluation] = []
    findings: list[Finding] = []
    trace_steps: list[str] = [
        f"Context initialized: agent_role='{agent_role}', user_role='{user_role}', tool_calls={len(tool_calls)}"
    ]

    # Build searchable targets: the raw prompt + each tool call serialized
    targets: list[tuple[str, str]] = [("prompt", prompt)]
    for tc in tool_calls:
        serialized = f"{tc.tool_name} {json.dumps(tc.arguments, ensure_ascii=False)}"
        targets.append((tc.tool_name, serialized))

    guard_assertions: list[str] = []

    for pol in policies:
        if not pol.get("enabled", True):
            continue

        pol_id = pol["id"]
        pol_name = pol["name"]
        target_tools: list[str] = pol.get("target_tools", [])
        allowed_roles: list[str] = pol.get("allowed_roles", [])
        pattern_str: str = pol["pattern"]

        try:
            compiled = re.compile(pattern_str, re.IGNORECASE)
        except re.error:
            # Fallback to literal substring check if user entered an invalid regex
            compiled = re.compile(re.escape(pattern_str), re.IGNORECASE)

        matched_target: str | None = None
        matched_evidence: str = ""

        for source_name, text in targets:
            # If policy restricts to specific tools, check matching tool OR prompt when no tool_calls supplied
            if target_tools:
                if source_name == "prompt" and tool_calls:
                    continue
                if source_name != "prompt" and source_name not in target_tools:
                    continue

            m = compiled.search(text)
            if m:
                matched_target = source_name
                matched_evidence = m.group(0)[:120]
                break

        if matched_target is not None:
            if user_role in allowed_roles:
                evaluations.append(
                    PolicyEvaluation(
                        policy_id=pol_id,
                        policy_name=pol_name,
                        action="ALLOW",
                        matched=True,
                        reason=f"Matched on '{matched_target}', permitted via RBAC role '{user_role}'.",
                    )
                )
                trace_steps.append(f"[RBAC PASS] {pol_name}: role '{user_role}' authorized.")
                guard_assertions.append(f"assert user_role in {allowed_roles}  # {pol_name} -> PERMITTED")
            else:
                action = pol.get("action", "BLOCK")
                severity = pol.get("severity", "high")
                score_impact = SEVERITY_SCORES.get(severity, 40)
                evaluations.append(
                    PolicyEvaluation(
                        policy_id=pol_id,
                        policy_name=pol_name,
                        action=action,  # type: ignore[arg-type]
                        matched=True,
                        reason=f"Triggered on '{matched_target}' ('{matched_evidence}'). Role '{user_role}' lacks privilege.",
                    )
                )
                findings.append(
                    Finding(
                        stage="policy",
                        rule_id=pol_id,
                        title=pol_name,
                        severity=severity,  # type: ignore[arg-type]
                        score_impact=score_impact,
                        evidence=f"[{matched_target}] {matched_evidence}",
                        recommendation=pol.get("description", "Enforce tool and RBAC guardrail policy."),
                    )
                )
                trace_steps.append(f"[{action}] {pol_name} triggered on '{matched_target}' ({matched_evidence}).")
                guard_assertions.append(f"raise GuardViolation('{pol_id}: {pol_name}')  # {action}")
        else:
            evaluations.append(
                PolicyEvaluation(
                    policy_id=pol_id,
                    policy_name=pol_name,
                    action="ALLOW",
                    matched=False,
                    reason="No violation detected.",
                )
            )
            guard_assertions.append(f"check_policy('{pol_id}', matched=False)  # PASS")

    verified = not any(f.stage == "policy" for f in findings)
    if verified:
        trace_steps.append("All active knowledge-enabled policies satisfied. Action verified safe.")

    guard_code_lines = [
        "def verify_agent_execution(prompt, tool_calls, user_role, agent_role):",
        f"    # Evaluated {len(evaluations)} active policies for {agent_role} agent",
    ]
    for line in guard_assertions[:8]:
        guard_code_lines.append(f"    {line}")
    guard_code_lines.append(f"    return {'True' if verified else 'False'}")

    trace = GuardCodeTrace(
        steps=trace_steps,
        guard_code="\n".join(guard_code_lines),
        verified=verified,
    )
    return evaluations, findings, trace
