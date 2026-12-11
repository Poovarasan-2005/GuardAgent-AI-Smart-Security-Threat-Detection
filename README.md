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
  - Security Overview Dashboard
  - Protected Agent Chat Sandbox with live GuardCode trace
  - Standalone Guardrail & Tool-Call Inspector
  - Automated Red-Team Attack Lab (10 benchmark scenarios)
  - Policy Studio & Engine Settings
  - Searchable & exportable Audit Logs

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
