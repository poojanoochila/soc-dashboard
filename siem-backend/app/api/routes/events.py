from typing import Optional
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException, Query
from bson import ObjectId

from app.core.security import get_current_user
from app.core.database import get_db
from app.models.schemas import LogEventCreate, LogEventOut, PaginatedResponse
from app.services.ingestion_service import process_single_event

router = APIRouter(prefix="/events", tags=["events"])


def _serialize_event(doc: dict) -> dict:
    doc["id"] = str(doc.pop("_id"))
    return doc


@router.get("/", response_model=PaginatedResponse)
async def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    severity: Optional[str] = None,
    label: Optional[str] = None,
    source_ip: Optional[str] = None,
    mitre_technique_id: Optional[str] = None,
    hours: Optional[int] = Query(None, description="Filter events from last N hours"),
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    query = {}

    if severity:
        query["severity"] = severity
    if label:
        query["label"] = {"$regex": label, "$options": "i"}
    if source_ip:
        query["source_ip"] = source_ip
    if mitre_technique_id:
        query["mitre_technique_id"] = mitre_technique_id
    if hours:
        since = datetime.utcnow() - timedelta(hours=hours)
        query["timestamp"] = {"$gte": since}

    total = await db.log_events.count_documents(query)
    skip = (page - 1) * page_size

    cursor = db.log_events.find(query).sort("timestamp", -1).skip(skip).limit(page_size)
    items = await cursor.to_list(length=page_size)

    return PaginatedResponse(
        items=[_serialize_event(e) for e in items],
        total=total,
        page=page,
        page_size=page_size,
        pages=max(1, -(-total // page_size)),
    )


@router.get("/{event_id}")
async def get_event(
    event_id: str,
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    try:
        doc = await db.log_events.find_one({"_id": ObjectId(event_id)})
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid event ID")
    if not doc:
        raise HTTPException(status_code=404, detail="Event not found")
    return _serialize_event(doc)


@router.post("/", status_code=201)
async def ingest_event(
    event: LogEventCreate,
    current_user: dict = Depends(get_current_user),
):
    """Ingest a single log event through the full pipeline."""
    event_id = await process_single_event(event.model_dump())
    if not event_id:
        raise HTTPException(status_code=500, detail="Failed to process event")
    return {"id": event_id, "message": "Event ingested and processed"}


@router.delete("/{event_id}")
async def delete_event(
    event_id: str,
    current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    db = get_db()
    try:
        result = await db.log_events.delete_one({"_id": ObjectId(event_id)})
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid event ID")
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Event not found")
    return {"message": "Event deleted"}


@router.get("/stats/label-distribution")
async def label_distribution(
    hours: int = Query(24),
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    since = datetime.utcnow() - timedelta(hours=hours)
    pipeline = [
        {"$match": {"timestamp": {"$gte": since}}},
        {"$group": {"_id": "$label", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
    ]
    result = await db.log_events.aggregate(pipeline).to_list(length=50)
    return [{"label": r["_id"], "count": r["count"]} for r in result]


@router.get("/stats/severity-over-time")
async def severity_over_time(
    hours: int = Query(24),
    interval_minutes: int = Query(60),
    current_user: dict = Depends(get_current_user),
):
    """Events bucketed by time interval and severity."""
    db = get_db()
    since = datetime.utcnow() - timedelta(hours=hours)
    pipeline = [
        {"$match": {"timestamp": {"$gte": since}, "label": {"$ne": "BENIGN"}}},
        {
            "$group": {
                "_id": {
                    "severity": "$severity",
                    "bucket": {
                        "$subtract": [
                            {"$toLong": "$timestamp"},
                            {
                                "$mod": [
                                    {"$toLong": "$timestamp"},
                                    interval_minutes * 60 * 1000,
                                ]
                            },
                        ]
                    },
                },
                "count": {"$sum": 1},
            }
        },
        {"$sort": {"_id.bucket": 1}},
    ]
    result = await db.log_events.aggregate(pipeline).to_list(length=1000)
    return result
