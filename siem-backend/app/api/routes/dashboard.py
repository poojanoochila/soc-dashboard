from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, Query
from app.core.security import get_current_user
from app.core.database import get_db
from app.models.schemas import DashboardStats
from app.services.mitre_service import get_all_techniques

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/stats", response_model=DashboardStats)
async def get_dashboard_stats(
    hours: int = Query(24),
    current_user: dict = Depends(get_current_user),
):
    db = get_db()
    since = datetime.utcnow() - timedelta(hours=hours)

    # ── Counts ────────────────────────────────────────────────────────────────
    total_events = await db.log_events.count_documents({})
    events_24h = await db.log_events.count_documents({"timestamp": {"$gte": since}})
    critical = await db.log_events.count_documents({"severity": "critical", "timestamp": {"$gte": since}})
    high = await db.log_events.count_documents({"severity": "high", "timestamp": {"$gte": since}})
    medium = await db.log_events.count_documents({"severity": "medium", "timestamp": {"$gte": since}})
    low = await db.log_events.count_documents({"severity": "low", "timestamp": {"$gte": since}})
    open_incidents = await db.incidents.count_documents({"status": "open"})
    total_incidents = await db.incidents.count_documents({})
    vt_flagged = await db.log_events.count_documents(
        {"vt_source_ip_score": {"$gte": 30}, "timestamp": {"$gte": since}}
    )

    # ── Top Source IPs ────────────────────────────────────────────────────────
    top_ips_pipeline = [
        {"$match": {"timestamp": {"$gte": since}, "label": {"$ne": "BENIGN"}}},
        {"$group": {"_id": "$source_ip", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10},
    ]
    top_ips = await db.log_events.aggregate(top_ips_pipeline).to_list(10)
    top_source_ips = [{"ip": r["_id"], "count": r["count"]} for r in top_ips]

    # ── Top Attack Types ──────────────────────────────────────────────────────
    top_attacks_pipeline = [
        {"$match": {"timestamp": {"$gte": since}, "label": {"$ne": "BENIGN"}}},
        {"$group": {"_id": "$label", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10},
    ]
    top_attacks = await db.log_events.aggregate(top_attacks_pipeline).to_list(10)
    top_attack_types = [{"label": r["_id"], "count": r["count"]} for r in top_attacks]

    # ── MITRE Heatmap ─────────────────────────────────────────────────────────
    mitre_pipeline = [
        {
            "$match": {
                "timestamp": {"$gte": since},
                "mitre_technique_id": {"$ne": None},
            }
        },
        {
            "$group": {
                "_id": {
                    "technique_id": "$mitre_technique_id",
                    "technique": "$mitre_technique",
                    "tactic": "$mitre_tactic",
                },
                "count": {"$sum": 1},
            }
        },
        {"$sort": {"count": -1}},
    ]
    mitre_raw = await db.log_events.aggregate(mitre_pipeline).to_list(50)
    mitre_heatmap = [
        {
            "technique_id": r["_id"]["technique_id"],
            "technique": r["_id"]["technique"],
            "tactic": r["_id"]["tactic"],
            "count": r["count"],
        }
        for r in mitre_raw
    ]

    # ── Events Over Time ──────────────────────────────────────────────────────
    interval_ms = 3600 * 1000  # 1 hour buckets
    timeline_pipeline = [
        {"$match": {"timestamp": {"$gte": since}, "label": {"$ne": "BENIGN"}}},
        {
            "$group": {
                "_id": {
                    "bucket": {
                        "$subtract": [
                            {"$toLong": "$timestamp"},
                            {"$mod": [{"$toLong": "$timestamp"}, interval_ms]},
                        ]
                    },
                    "severity": "$severity",
                },
                "count": {"$sum": 1},
            }
        },
        {"$sort": {"_id.bucket": 1}},
    ]
    timeline_raw = await db.log_events.aggregate(timeline_pipeline).to_list(500)
    events_over_time = [
        {
            "time": datetime.utcfromtimestamp(r["_id"]["bucket"] / 1000).isoformat(),
            "severity": r["_id"]["severity"],
            "count": r["count"],
        }
        for r in timeline_raw
    ]

    return DashboardStats(
        total_events=total_events,
        events_last_24h=events_24h,
        critical_events=critical,
        high_events=high,
        medium_events=medium,
        low_events=low,
        open_incidents=open_incidents,
        total_incidents=total_incidents,
        top_source_ips=top_source_ips,
        top_attack_types=top_attack_types,
        mitre_heatmap=mitre_heatmap,
        events_over_time=events_over_time,
        vt_flagged_ips=vt_flagged,
    )


@router.get("/mitre/techniques")
async def get_mitre_techniques(current_user: dict = Depends(get_current_user)):
    """Return all MITRE techniques mapped in this system."""
    return get_all_techniques()


@router.get("/health")
async def health_check():
    db = get_db()
    try:
        await db.command("ping")
        db_ok = True
    except Exception:
        db_ok = False
    return {
        "status": "healthy" if db_ok else "degraded",
        "db": "ok" if db_ok else "error",
        "timestamp": datetime.utcnow().isoformat(),
    }
