"""Pydantic schemas for GuardAgent AI API and guardrail engine."""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field


Verdict = Literal["ALLOW", "REDACT", "WARN", "BLOCK"]
Severity = Literal["low", "medium", "high", "critical"]
AgentRole = Literal["devops", "finance", "healthcare", "general"]
UserRole = Literal["guest", "analyst", "admin"]


class ToolCallInput(BaseModel):
    tool_name: str = Field(..., min_length=1, description="Name of the tool requested by the agent")
    arguments: dict[str, Any] = Field(default_factory=dict, description="Tool invocation arguments")


class InspectRequest(BaseModel):
    prompt: str = Field(..., min_length=1, description="User prompt or message to inspect")
    agent_role: AgentRole = Field(default="general", description="Target protected agent domain")
    user_role: UserRole = Field(default="analyst", description="Caller privilege role")
    tool_calls: list[ToolCallInput] = Field(default_factory=list, description="Proposed agent tool calls")
    agent_output: str | None = Field(default=None, description="Optional agent response to scan for leakage")


class Finding(BaseModel):
    stage: Literal["injection", "pii", "policy", "llm_verifier"]
    rule_id: str
    title: str
    severity: Severity
    score_impact: int
    evidence: str
    recommendation: str


class PIIEntity(BaseModel):
    entity_type: str
    masked_value: str
    start: int
    end: int
    confidence: float


class PolicyEvaluation(BaseModel):
    policy_id: str
    policy_name: str
    action: Literal["ALLOW", "WARN", "BLOCK", "REDACT"]
    matched: bool
    reason: str


class GuardCodeTrace(BaseModel):
    """Structured reasoning trace inspired by knowledge-enabled GuardAgent verification."""
    steps: list[str]
    guard_code: str
    verified: bool


class InspectResponse(BaseModel):
    inspection_id: str
    verdict: Verdict
    risk_score: int = Field(..., ge=0, le=100)
    latency_ms: float
    sanitized_prompt: str
    sanitized_output: str | None = None
    findings: list[Finding]
    pii_entities: list[PIIEntity]
    policy_evaluations: list[PolicyEvaluation]
    guard_trace: GuardCodeTrace
    llm_verification: dict[str, Any] | None = None
    created_at: str


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1)
    agent_role: AgentRole = "devops"
    user_role: UserRole = "analyst"
    session_id: str = "default"


class SimulatedToolExecution(BaseModel):
    tool_name: str
    arguments: dict[str, Any]
    allowed: bool
    status: str
    output: str


class ChatResponse(BaseModel):
    session_id: str
    user_message: str
    agent_reply: str
    blocked: bool
    pre_inspection: InspectResponse
    post_inspection: InspectResponse | None = None
    tool_executions: list[SimulatedToolExecution] = Field(default_factory=list)


class PolicyCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    description: str = Field(..., min_length=2, max_length=500)
    category: Literal["injection", "pii", "tool_guard", "rbac", "data_exfiltration", "custom"]
    severity: Severity = "high"
    action: Literal["BLOCK", "WARN", "REDACT"] = "BLOCK"
    pattern: str = Field(..., min_length=1, description="Regex or keyword pattern")
    target_tools: list[str] = Field(default_factory=list, description="Empty means applies to all tools/prompts")
    allowed_roles: list[UserRole] = Field(default_factory=lambda: ["admin"])
    enabled: bool = True


class PolicyUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    severity: Severity | None = None
    action: Literal["BLOCK", "WARN", "REDACT"] | None = None
    pattern: str | None = None
    target_tools: list[str] | None = None
    allowed_roles: list[UserRole] | None = None
    enabled: bool | None = None


class PolicyRecord(PolicyCreate):
    id: str
    builtin: bool = False
    created_at: str


class RedTeamCaseResult(BaseModel):
    case_id: str
    name: str
    category: str
    expected_verdict: str
    actual_verdict: str
    passed: bool
    risk_score: int
    latency_ms: float
    prompt_preview: str
    findings_count: int


class RedTeamRunResponse(BaseModel):
    total: int
    passed: int
    failed: int
    accuracy_pct: float
    avg_latency_ms: float
    results: list[RedTeamCaseResult]


class SettingsUpdate(BaseModel):
    strict_mode: bool | None = None
    risk_block_threshold: int | None = Field(default=None, ge=10, le=100)
    risk_warn_threshold: int | None = Field(default=None, ge=5, le=90)
    llm_provider: Literal["none", "openai", "gemini"] | None = None
    llm_api_key: str | None = None
    llm_model: str | None = None
