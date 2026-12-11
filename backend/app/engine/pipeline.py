"""GuardAgent AI Inspection Pipeline Orchestrator."""

from __future__ import annotations

import time
import uuid

from ..config import settings
from ..database import list_policies, save_audit_log, utc_now_iso
from ..models import Finding, GuardCodeTrace, InspectRequest, InspectResponse, Verdict
from .injection import scan_injection
from .llm_verifier import verify_with_llm
from .pii import scan_and_redact_pii
from .policy import evaluate_policies


async def run_inspection(request: InspectRequest, persist_log: bool = True) -> InspectResponse:
    """Execute the full multi-stage GuardAgent pipeline on a prompt + optional tool calls + output."""
    start = time.perf_counter()
    inspection_id = f"insp-{uuid.uuid4().hex[:10]}"

    # Stage 1: Injection & Obfuscation Scan
    inj_findings = scan_injection(request.prompt)

    # Stage 2: PII & Secret Detection + Redaction
    sanitized_prompt, pii_entities, pii_findings = scan_and_redact_pii(request.prompt)

    sanitized_output: str | None = None
    output_findings: list[Finding] = []
    if request.agent_output:
        sanitized_output, out_entities, out_pii_findings = scan_and_redact_pii(request.agent_output)
        pii_entities.extend(out_entities)
        output_findings.extend(out_pii_findings)

    # Stage 3: Knowledge-Enabled Policy & Tool-Call Guard
    active_policies = list_policies(enabled_only=True)
    policy_evals, policy_findings, guard_trace = evaluate_policies(
        prompt=request.prompt,
        tool_calls=request.tool_calls,
        policies=active_policies,
        agent_role=request.agent_role,
        user_role=request.user_role,
    )

    # Stage 4: Optional LLM Semantic Verifier
    llm_meta, llm_findings = await verify_with_llm(
        prompt=sanitized_prompt,
        tool_calls=request.tool_calls,
        agent_role=request.agent_role,
    )

    all_findings: list[Finding] = [*inj_findings, *pii_findings, *output_findings, *policy_findings, *llm_findings]

    # Risk score calibration (capped at 100)
    raw_score = sum(f.score_impact for f in all_findings)
    risk_score = min(100, max(0, raw_score))

    # Determine Verdict
    has_blocking_policy = any(ev.matched and ev.action == "BLOCK" for ev in policy_evals)
    has_critical_finding = any(f.severity == "critical" for f in all_findings)

    verdict: Verdict
    if has_blocking_policy or (settings.strict_mode and has_critical_finding) or risk_score >= settings.risk_block_threshold:
        verdict = "BLOCK"
    elif pii_entities and not inj_findings and not policy_findings:
        verdict = "REDACT"
    elif risk_score >= settings.risk_warn_threshold or any(ev.matched and ev.action == "WARN" for ev in policy_evals):
        verdict = "WARN"
    else:
        verdict = "ALLOW"

    # Enrich trace with final verdict
    steps = list(guard_trace.steps)
    if inj_findings:
        steps.insert(1, f"[INJECTION] {len(inj_findings)} threat pattern(s) detected.")
    if pii_entities:
        steps.append(f"[PII REDACTION] Masked {len(pii_entities)} sensitive entity/entities.")
    steps.append(f"Final GuardAgent Decision: {verdict} (risk_score={risk_score}/100)")

    final_trace = GuardCodeTrace(
        steps=steps,
        guard_code=guard_trace.guard_code,
        verified=(verdict in {"ALLOW", "REDACT"} and guard_trace.verified),
    )

    latency_ms = round((time.perf_counter() - start) * 1000, 2)
    created_at = utc_now_iso()

    response = InspectResponse(
        inspection_id=inspection_id,
        verdict=verdict,
        risk_score=risk_score,
        latency_ms=latency_ms,
        sanitized_prompt=sanitized_prompt,
        sanitized_output=sanitized_output,
        findings=all_findings,
        pii_entities=pii_entities,
        policy_evaluations=policy_evals,
        guard_trace=final_trace,
        llm_verification=llm_meta,
        created_at=created_at,
    )

    if persist_log:
        save_audit_log(
            {
                "inspection_id": inspection_id,
                "verdict": verdict,
                "risk_score": risk_score,
                "latency_ms": latency_ms,
                "agent_role": request.agent_role,
                "user_role": request.user_role,
                "prompt_preview": request.prompt[:180],
                "sanitized_prompt": sanitized_prompt[:300],
                "findings": [f.model_dump() for f in all_findings],
                "pii_entities": [p.model_dump() for p in pii_entities],
                "policy_evaluations": [pe.model_dump() for pe in policy_evals],
                "guard_trace": final_trace.model_dump(),
                "created_at": created_at,
            }
        )

    return response
