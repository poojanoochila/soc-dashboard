from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from bson import ObjectId
from datetime import datetime

from app.core.security import get_current_user
from app.core.database import get_db
from app.models.schemas import IncidentCreate, IncidentUpdate, PaginatedResponse

router = APIRouter(prefix="/incidents", tags=["incidents"])


def _serialize_incident(doc: dict) -> dict:
    doc["id"] = str(doc.pop("_id"))
    return doc


@router.get("/", response_model=PaginatedResponse)
async def list_incidents(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    min_confidence: Optional[float] = Query(None, ge=0, le=1),
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    query = {}
    if status:
        query["status"] = status
    if severity:
        query["severity"] = severity
    if min_confidence is not None:
        query["confidence_score"] = {"$gte": min_confidence}

    total = await db.incidents.count_documents(query)
    skip = (page - 1) * page_size

    cursor = (
        db.incidents.find(query)
        .sort([("confidence_score", -1), ("created_at", -1)])
        .skip(skip)
        .limit(page_size)
    )
    items = await cursor.to_list(length=page_size)

    return PaginatedResponse(
        items=[_serialize_incident(i) for i in items],
        total=total,
        page=page,
        page_size=page_size,
        pages=max(1, -(-total // page_size)),
    )


@router.get("/{incident_id}")
async def get_incident(
    incident_id: str,
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    try:
        doc = await db.incidents.find_one({"_id": ObjectId(incident_id)})
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid incident ID")
    if not doc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return _serialize_incident(doc)


@router.post("/", status_code=201)
async def create_incident(
    incident: IncidentCreate,
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    now = datetime.utcnow()
    doc = {
        **incident.model_dump(),
        "status": "open",
        "confidence_score": 0.5,
        "mitre_techniques": [],
        "source_ips": [],
        "dest_ips": [],
        "rules_matched": ["manual"],
        "assignee": current_user.get("username"),
        "notes": None,
        "created_at": now,
        "updated_at": now,
    }
    result = await db.incidents.insert_one(doc)
    return {"id": str(result.inserted_id), "message": "Incident created"}


@router.patch("/{incident_id}")
async def update_incident(
    incident_id: str,
    update: IncidentUpdate,
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    update_data = {k: v for k, v in update.model_dump().items() if v is not None}
    update_data["updated_at"] = datetime.utcnow()

    try:
        result = await db.incidents.update_one(
            {"_id": ObjectId(incident_id)},
            {"$set": update_data},
        )
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid incident ID")

    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Incident not found")

    return {"message": "Incident updated"}


@router.delete("/{incident_id}")
async def delete_incident(
    incident_id: str,
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    db = get_db()
    try:
        result = await db.incidents.delete_one({"_id": ObjectId(incident_id)})
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid incident ID")
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"message": "Incident deleted"}


@router.get("/{incident_id}/events")
async def get_incident_events(
    incident_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Return all log events linked to this incident."""
    db = get_db()
    try:
        incident = await db.incidents.find_one({"_id": ObjectId(incident_id)})
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid incident ID")
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    event_ids = [ObjectId(eid) for eid in incident.get("related_event_ids", []) if eid]
    cursor = db.log_events.find({"_id": {"$in": event_ids}}).limit(100)
    events = await cursor.to_list(length=100)
    for e in events:
        e["id"] = str(e.pop("_id"))
    return events
