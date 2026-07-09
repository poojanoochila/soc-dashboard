"""
Log Ingestion Service
─────────────────────
Orchestrates the full pipeline:
  1. Parse raw event (CICIDS CSV row or direct API POST)
  2. Apply MITRE ATT&CK mapping
  3. Enrich with VirusTotal (async, rate-limited)
  4. Store in MongoDB
  5. Run correlation engine
"""

from datetime import datetime
from typing import Dict, Any, Optional
from loguru import logger

from app.core.database import get_db
from app.services.mitre_service import map_label_to_mitre
from app.services.virustotal_service import check_ip, compute_vt_risk_score
from app.services.correlation_engine import correlate_event


async def process_single_event(raw_event: Dict[str, Any]) -> Optional[str]:
    """
    Full pipeline for a single event.
    Returns the MongoDB _id as string, or None on error.
    """
    db = get_db()

    # 1. MITRE mapping
    label = raw_event.get("label", "BENIGN")
    mitre = map_label_to_mitre(label)

    # 2. Build event document
    now = datetime.utcnow()
    event_doc = {
        "timestamp": raw_event.get("timestamp") or now,
        "source_ip": raw_event.get("source_ip", "0.0.0.0"),
        "dest_ip": raw_event.get("dest_ip", "0.0.0.0"),
        "source_port": raw_event.get("source_port"),
        "dest_port": raw_event.get("dest_port"),
        "protocol": raw_event.get("protocol"),
        "flow_duration": raw_event.get("flow_duration"),
        "total_fwd_packets": raw_event.get("total_fwd_packets"),
        "total_bwd_packets": raw_event.get("total_bwd_packets"),
        "flow_bytes_per_sec": raw_event.get("flow_bytes_per_sec"),
        "flow_packets_per_sec": raw_event.get("flow_packets_per_sec"),
        "label": label,
        "severity": mitre.get("severity", "low"),
        "mitre_tactic": mitre.get("mitre_tactic"),
        "mitre_technique": mitre.get("mitre_technique"),
        "mitre_technique_id": mitre.get("mitre_technique_id"),
        "raw_features": raw_event.get("raw_features", {}),
        "vt_source_ip_score": None,
        "vt_dest_ip_score": None,
        "vt_enriched": False,
        "processed": False,
        "incident_id": None,
        "created_at": now,
    }

    # 3. VT enrichment (skip for BENIGN to save API quota)
    if label != "BENIGN":
        src_vt = await check_ip(event_doc["source_ip"])
        dst_vt = await check_ip(event_doc["dest_ip"])

        if src_vt:
            event_doc["vt_source_ip_score"] = compute_vt_risk_score(src_vt)
        if dst_vt:
            event_doc["vt_dest_ip_score"] = compute_vt_risk_score(dst_vt)
        if src_vt or dst_vt:
            event_doc["vt_enriched"] = True

    # 4. Store in MongoDB
    try:
        result = await db.log_events.insert_one(event_doc)
        event_doc["_id"] = result.inserted_id
        event_id = str(result.inserted_id)

        # Mark as processed
        await db.log_events.update_one(
            {"_id": result.inserted_id},
            {"$set": {"processed": True}},
        )
        event_doc["processed"] = True

        # 5. Correlation (only for attacks)
        if label != "BENIGN":
            await correlate_event(event_doc)

        return event_id

    except Exception as e:
        logger.error(f"Failed to store event: {e}")
        return None


async def bulk_insert_events(events: list[Dict[str, Any]]) -> int:
    """
    Insert a batch of events without VT enrichment or correlation
    (used for fast CICIDS bulk ingestion).
    Returns count of inserted documents.
    """
    db = get_db()
    if not events:
        return 0

    now = datetime.utcnow()
    docs = []
    for raw in events:
        label = raw.get("label", "BENIGN")
        mitre = map_label_to_mitre(label)
        docs.append({
            "timestamp": raw.get("timestamp") or now,
            "source_ip": raw.get("source_ip", "0.0.0.0"),
            "dest_ip": raw.get("dest_ip", "0.0.0.0"),
            "source_port": raw.get("source_port"),
            "dest_port": raw.get("dest_port"),
            "protocol": raw.get("protocol"),
            "flow_duration": raw.get("flow_duration"),
            "total_fwd_packets": raw.get("total_fwd_packets"),
            "total_bwd_packets": raw.get("total_bwd_packets"),
            "flow_bytes_per_sec": raw.get("flow_bytes_per_sec"),
            "flow_packets_per_sec": raw.get("flow_packets_per_sec"),
            "label": label,
            "severity": mitre.get("severity", "low"),
            "mitre_tactic": mitre.get("mitre_tactic"),
            "mitre_technique": mitre.get("mitre_technique"),
            "mitre_technique_id": mitre.get("mitre_technique_id"),
            "raw_features": raw.get("raw_features", {}),
            "vt_source_ip_score": None,
            "vt_dest_ip_score": None,
            "vt_enriched": False,
            "processed": True,
            "incident_id": None,
            "created_at": now,
        })

    try:
        result = await db.log_events.insert_many(docs, ordered=False)
        return len(result.inserted_ids)
    except Exception as e:
        logger.error(f"Bulk insert error: {e}")
        return 0
