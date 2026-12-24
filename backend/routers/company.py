"""Protected company database explorer (operator-only) and reset control."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

import audit
import auth
import company_database
from database import get_db
from mock_services import customer_db
from models import User, now
from ws_manager import manager

router = APIRouter(tags=["company"])


@router.get("/company/overview")
def get_company_overview(user: User = Depends(auth.require_reader)):
    """Table inventory and row counts of the protected company system."""
    return company_database.get_database_overview()


@router.get("/company/tables/{table_name}")
def get_company_table_data(table_name: str, limit: int = 50, user: User = Depends(auth.require_reader)):
    try:
        return company_database.get_table_rows(table_name, limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/company/reset")
def reset_company_database(user: User = Depends(auth.require_admin), db: Session = Depends(get_db)):
    """Reset the company database to its seed state (admin only, audited)."""
    result = company_database.reset_company_db()
    audit.record_event(
        db, event_type="company_database_reset", user_id=user.id, decision="ALLOW",
        message=f"Protected company database reset to seed state by {user.name}",
    )
    manager.broadcast_sync({
        "event_type": "company_database_reset", "by": user.name, "timestamp": now().isoformat() + "Z",
    })
    return result


@router.post("/customers/export")
def reject_customer_export():
    """There is deliberately no direct HTTP route to the protected export operation."""
    raise HTTPException(status_code=404, detail="Not found")


@router.get("/customers/{customer_id}")
def get_customer_details(customer_id: str, user: User = Depends(auth.require_reader)):
    """Support-safe customer profile (operator console only)."""
    try:
        return customer_db.get_customer(customer_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
