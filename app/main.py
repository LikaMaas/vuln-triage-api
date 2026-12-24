"""Vulnerability Triage API.

A small REST API to collect security findings (e.g. from SAST/SCA scans),
store them in SQLite and rank them by risk, so teams know what to fix first.
"""

from contextlib import asynccontextmanager
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from app import db
from app.scoring import priority_score, severity_from_cvss

Criticality = Literal["low", "medium", "high"]
Status = Literal["open", "in_progress", "fixed", "accepted"]


class FindingIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    component: str = Field(min_length=1, max_length=200)
    cvss: float = Field(ge=0.0, le=10.0)
    asset_criticality: Criticality = "medium"
    internet_facing: bool = False
    exploit_available: bool = False
    source: str = Field(default="manual", max_length=50)


class StatusUpdate(BaseModel):
    status: Status


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="Vulnerability Triage API", version="1.0.0", lifespan=lifespan)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/findings", status_code=201)
def create_finding(finding: FindingIn):
    data = finding.model_dump()
    data["severity"] = severity_from_cvss(finding.cvss)
    data["priority"] = priority_score(
        finding.cvss,
        finding.asset_criticality,
        finding.internet_facing,
        finding.exploit_available,
    )
    return db.insert_finding(data)


@app.post("/findings/import", status_code=201)
def import_findings(findings: list[FindingIn]):
    """Bulk import, e.g. converted output of a dependency scanner."""
    return {"imported": len([create_finding(f) for f in findings])}


@app.get("/findings")
def list_findings(
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None,
    status: Optional[Status] = None,
    limit: int = Query(default=50, ge=1, le=500),
):
    """Findings sorted by priority, highest risk first."""
    return db.list_findings(severity=severity, status=status, limit=limit)


@app.patch("/findings/{finding_id}")
def update_status(finding_id: int, update: StatusUpdate):
    finding = db.update_status(finding_id, update.status)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@app.get("/stats")
def stats():
    """Open findings per severity, for a quick management overview."""
    return db.open_stats()
