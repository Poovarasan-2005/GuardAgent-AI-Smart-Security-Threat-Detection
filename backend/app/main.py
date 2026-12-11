"""FastAPI entrypoint for GuardAgent AI."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .database import init_db
from .routers import guard, logs, policies


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="GuardAgent AI",
    description="Multi-stage AI Agent Guardrail, Policy Reasoning & Threat Inspection Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(guard.router)
app.include_router(policies.router)
app.include_router(logs.router)


@app.get("/api/health")
async def health_check() -> dict[str, str]:
    return {"status": "healthy", "service": "GuardAgent AI"}
