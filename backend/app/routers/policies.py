"""Policy management CRUD endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ..database import create_policy, delete_policy, list_policies, update_policy
from ..models import PolicyCreate, PolicyRecord, PolicyUpdate

router = APIRouter(prefix="/api/policies", tags=["policies"])


@router.get("", response_model=list[PolicyRecord])
async def get_all_policies() -> list[PolicyRecord]:
    return [PolicyRecord(**p) for p in list_policies()]


@router.post("", response_model=PolicyRecord, status_code=201)
async def add_policy(payload: PolicyCreate) -> PolicyRecord:
    created = create_policy(payload.model_dump())
    return PolicyRecord(**created)


@router.patch("/{policy_id}", response_model=PolicyRecord)
async def modify_policy(policy_id: str, payload: PolicyUpdate) -> PolicyRecord:
    updated = update_policy(policy_id, payload.model_dump())
    if not updated:
        raise HTTPException(status_code=404, detail="Policy not found")
    return PolicyRecord(**updated)


@router.delete("/{policy_id}")
async def remove_policy(policy_id: str) -> dict[str, str]:
    deleted = delete_policy(policy_id)
    if not deleted:
        raise HTTPException(status_code=400, detail="Policy not found or built-in policy cannot be deleted")
    return {"status": "deleted", "id": policy_id}
