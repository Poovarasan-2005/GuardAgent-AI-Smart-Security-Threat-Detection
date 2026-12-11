"""Audit logs, telemetry metrics, and runtime settings endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Query

from ..config import settings
from ..database import clear_audit_logs, get_metrics_summary, list_audit_logs
from ..models import SettingsUpdate

router = APIRouter(prefix="/api", tags=["observability"])


@router.get("/logs")
async def get_logs(
    limit: int = Query(default=50, ge=1, le=200),
    verdict: str | None = Query(default=None),
    search: str | None = Query(default=None),
) -> list[dict]:
    return list_audit_logs(limit=limit, verdict=verdict, search=search)


@router.delete("/logs")
async def purge_logs() -> dict[str, int]:
    deleted = clear_audit_logs()
    return {"deleted": deleted}


@router.get("/metrics")
async def get_metrics() -> dict:
    return get_metrics_summary()


@router.get("/settings")
async def get_settings() -> dict:
    return {
        "strict_mode": settings.strict_mode,
        "risk_block_threshold": settings.risk_block_threshold,
        "risk_warn_threshold": settings.risk_warn_threshold,
        "llm_provider": settings.llm_provider,
        "llm_model": settings.llm_model,
        "llm_key_configured": bool(settings.llm_api_key),
    }


@router.patch("/settings")
async def update_settings(payload: SettingsUpdate) -> dict:
    if payload.strict_mode is not None:
        settings.strict_mode = payload.strict_mode
    if payload.risk_block_threshold is not None:
        settings.risk_block_threshold = payload.risk_block_threshold
    if payload.risk_warn_threshold is not None:
        settings.risk_warn_threshold = payload.risk_warn_threshold
    if payload.llm_provider is not None:
        settings.llm_provider = payload.llm_provider
    if payload.llm_api_key is not None:
        settings.llm_api_key = payload.llm_api_key.strip()
    if payload.llm_model is not None:
        settings.llm_model = payload.llm_model.strip()
    return await get_settings()
