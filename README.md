# GuardAgent AI

**GuardAgent AI** is a full-stack LLM Agent Security & Guardrail Platform featuring a 4-stage inspection pipeline, knowledge-enabled policy & RBAC verification (`GuardCode`), an interactive Protected Agent Sandbox, and an automated Red-Team Attack Lab.

## Architecture

- **Backend (`backend/`)**: Python **FastAPI** + **SQLite**
  - **Stage 1 (`app/engine/injection.py`)**: Prompt injection, jailbreak persona, delimiter spoofing, and Base64 obfuscation scanner.
  - **Stage 2 (`app/engine/pii.py`)**: PII & secret detector (API keys, JWTs, passwords, SSNs, Luhn-validated credit cards, emails, phone numbers) with automatic redaction.
  - **Stage 3 (`app/engine/policy.py`)**: Knowledge-enabled tool-call & RBAC policy evaluator generating verifiable `GuardCode` reasoning traces.
  - **Stage 4 (`app/engine/llm_verifier.py`)**: Optional OpenAI / Gemini semantic verifier (works 100% locally with zero API keys by default).
  - **Protected Agent Simulator (`app/simulator/agent.py`)**: Pre- and post-execution guardrail wrapper around DevOps, Finance, Healthcare, and General AI agents.
- **Frontend (`frontend/`)**: **React + Vite** Security Operations Console
  - Security Overview Dashboard (`Dashboard.jsx`)
  - Protected Agent Chat Sandbox with live GuardCode trace (`SandboxChat.jsx`)
  - Standalone Guardrail & Tool-Call Inspector (`PromptScanner.jsx`)
  - Automated Red-Team Attack Lab (`RedTeamLab.jsx`)
  - Policy Studio & Engine Settings (`PolicyStudio.jsx`)
  - Searchable & exportable Audit Logs (`AuditLogs.jsx`)

## Architecture Diagram

```mermaid
flowchart TD
    UI["React + Vite Security Operations Console<br/>Dashboard · SandboxChat · PromptScanner · RedTeamLab · PolicyStudio · AuditLogs"]
    API["FastAPI Gateway & Routers<br/>guard.py · policies.py · logs.py"]

    subgraph Pipeline["4-Stage Guardrail Inspection Pipeline (pipeline.py)"]
        S1["Stage 1: Injection Scanner<br/>Prompt Injection · Jailbreak · Delimiters · Base64"]
        S2["Stage 2: PII & Secret Detector<br/>API Keys · JWT · SSN · Luhn Cards · Auto-Redaction"]
        S3["Stage 3: Policy & RBAC Engine<br/>Tool-Call Guardrails & GuardCode Reasoning Trace"]
        S4["Stage 4: Semantic LLM Verifier<br/>Optional OpenAI / Gemini Deep Check"]
        S1 --> S2 --> S3 --> S4
    end

    SIM["Protected Agent Simulator (agent.py)<br/>Pre- & Post-Execution Guardrails: DevOps · Finance · Healthcare · General"]
    DB[("SQLite Store (database.py)<br/>Policies · RBAC Rules · Audit Logs · Attack Metrics")]

    UI -->|"REST / JSON"| API
    API --> Pipeline
    S4 -->|"ALLOW / REDACT / BLOCK"| SIM
    SIM -->|"Post-Execution Scan"| S2
    API <--> DB
    Pipeline -->|"Audit Trace & GuardCode"| DB
```

## Quick Start

### 1. Run Backend
```powershell
cd backend
.\.venv\Scripts\uvicorn app.main:app --reload --port 8000
```

### 2. Run Frontend
```powershell
cd frontend
npm run dev
```

Or run both in separate terminals with:
```powershell
.\start.ps1
```

### 3. Run Tests
```powershell
cd backend
.\.venv\Scripts\pytest -v
```

## Future Enhancements

- **Drop-In LLM & Agent SDK Proxy**: OpenAI-compatible HTTP gateway and middleware adapters for LangGraph, CrewAI, and MCP tool servers.
- **Embedding & Transformer Jailbreak Classifier**: Local ONNX/embedding-based semantic intent detection alongside regex/heuristic rules for zero-day prompt attacks.
- **Streaming Token-Level Output Guardrails**: Real-time SSE/WebSocket chunk inspection to redact leaked secrets or policy violations mid-stream.
- **Policy-as-Code & Versioning**: Import/export policies in YAML or OPA/Rego format with Git-backed rule diffs, dry-run simulation, and rollback.
- **Enterprise SIEM & Alert Webhooks**: Forward high-severity blocked events and Red-Team regressions to Slack, Microsoft Teams, Splunk, or Sentinel.
- **Multi-Tenant Auth & Compliance Reports**: OIDC/SSO integration with automated SOC 2 / OWASP LLM Top-10 compliance audit PDF/CSV exports.
