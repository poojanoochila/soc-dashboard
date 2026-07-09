"""
Correlation Engine
──────────────────
Groups related log events into Incidents using rules:
  R1  Same source IP with 3+ distinct attack techniques → Incident
  R2  DDoS/DoS burst: ≥10 events in 60s from same src IP → Incident
  R3  Brute-force: ≥5 auth-related events in 120s → Incident
  R4  Critical severity single event → auto-incident
  R5  VT-confirmed malicious IP with any attack traffic → Incident

Confidence score = weighted average of:
  - MITRE severity weight
  - VT risk score contribution
  - Event count (diminishing returns)
  - Rule match count
"""

from datetime import datetime, timedelta
from typing import List, Dict, Any
from loguru import logger

from app.core.database import get_db
from app.services.mitre_service import get_severity_score
from app.services.virustotal_service import compute_vt_risk_score


BRUTE_FORCE_TECHNIQUES = {"T1110", "T1110.003", "T1212"}
DOS_TECHNIQUES = {"T1498", "T1499"}
RECON_TECHNIQUES = {"T1046"}


async def _get_recent_events(
    source_ip: str, minutes: int = 10, limit: int = 200
) -> List[Dict[str, Any]]:
    db = get_db()
    since = datetime.utcnow() - timedelta(minutes=minutes)
    cursor = db.log_events.find(
        {"source_ip": source_ip, "timestamp": {"$gte": since}, "label": {"$ne": "BENIGN"}},
        sort=[("timestamp", 1)],
        limit=limit,
    )
    return await cursor.to_list(length=limit)


async def _get_events_in_window(
    source_ip: str, start: datetime, end: datetime
) -> List[Dict[str, Any]]:
    db = get_db()
    cursor = db.log_events.find(
        {
            "source_ip": source_ip,
            "timestamp": {"$gte": start, "$lte": end},
        }
    )
    return await cursor.to_list(length=500)


def _compute_confidence(events: List[Dict], rules_matched: List[str]) -> float:
    """Compute 0–1 confidence score for an incident."""
    if not events:
        return 0.0

    # Severity contribution (avg severity score)
    sev_scores = [get_severity_score(e.get("severity")) for e in events]
    avg_sev = sum(sev_scores) / len(sev_scores) / 100  # normalize to 0-1

    # VT contribution
    vt_scores = []
    for e in events:
        src_vt = e.get("vt_source_ip_score") or 0
        dst_vt = e.get("vt_dest_ip_score") or 0
        vt_scores.append(max(src_vt, dst_vt) / 100)
    avg_vt = sum(vt_scores) / len(vt_scores) if vt_scores else 0

    # Event count contribution (log scale, cap at 50 events → 1.0)
    import math
    count_score = min(math.log(len(events) + 1) / math.log(51), 1.0)

    # Rule match contribution
    rule_score = min(len(rules_matched) / 3, 1.0)

    # Weighted sum
    confidence = (
        avg_sev * 0.35
        + avg_vt * 0.25
        + count_score * 0.20
        + rule_score * 0.20
    )
    return round(confidence, 4)


def _build_incident_doc(
    title: str,
    description: str,
    severity: str,
    events: List[Dict],
    rules_matched: List[str],
) -> Dict[str, Any]:
    now = datetime.utcnow()
    event_ids = [str(e["_id"]) for e in events]
    source_ips = list({e.get("source_ip") for e in events if e.get("source_ip")})
    dest_ips = list({e.get("dest_ip") for e in events if e.get("dest_ip")})
    techniques = list({e.get("mitre_technique_id") for e in events if e.get("mitre_technique_id")})

    return {
        "title": title,
        "description": description,
        "severity": severity,
        "status": "open",
        "confidence_score": _compute_confidence(events, rules_matched),
        "related_event_ids": event_ids,
        "mitre_techniques": techniques,
        "source_ips": source_ips,
        "dest_ips": dest_ips,
        "rules_matched": rules_matched,
        "assignee": None,
        "notes": None,
        "created_at": now,
        "updated_at": now,
    }


async def _incident_exists_for_ip(source_ip: str) -> bool:
    """Avoid duplicate incidents for same source within 1 hour."""
    db = get_db()
    since = datetime.utcnow() - timedelta(hours=1)
    existing = await db.incidents.find_one(
        {
            "source_ips": source_ip,
            "created_at": {"$gte": since},
            "status": {"$ne": "false_positive"},
        }
    )
    return existing is not None


async def correlate_event(event: Dict[str, Any]) -> None:
    """
    Called after each event is processed.
    Applies all correlation rules and creates incidents as needed.
    """
    db = get_db()
    source_ip = event.get("source_ip")
    label = event.get("label", "BENIGN")
    severity = event.get("severity", "low")
    technique_id = event.get("mitre_technique_id")
    vt_src = event.get("vt_source_ip_score", 0) or 0

    if label == "BENIGN":
        return

    # R4: Critical single event → immediate incident
    if severity == "critical":
        if not await _incident_exists_for_ip(source_ip):
            recent = await _get_recent_events(source_ip, minutes=30)
            doc = _build_incident_doc(
                title=f"Critical Alert: {label} from {source_ip}",
                description=f"Critical severity event detected. Attack type: {label}. "
                            f"MITRE Technique: {technique_id}.",
                severity="critical",
                events=recent or [event],
                rules_matched=["R4_critical_event"],
            )
            result = await db.incidents.insert_one(doc)
            incident_id = str(result.inserted_id)
            # Tag related events
            await db.log_events.update_many(
                {"source_ip": source_ip, "label": {"$ne": "BENIGN"}},
                {"$set": {"incident_id": incident_id}},
            )
            logger.info(f"[Correlation R4] Incident created for critical event from {source_ip}")
        return

    # R5: VT-confirmed malicious IP
    if vt_src >= 30 and not await _incident_exists_for_ip(source_ip):
        recent = await _get_recent_events(source_ip, minutes=60)
        if recent:
            doc = _build_incident_doc(
                title=f"VT-Malicious IP Traffic: {source_ip}",
                description=f"Source IP {source_ip} confirmed malicious by VirusTotal "
                            f"(score: {vt_src}/100). Detected {len(recent)} events.",
                severity="high",
                events=recent,
                rules_matched=["R5_vt_malicious_ip"],
            )
            result = await db.incidents.insert_one(doc)
            incident_id = str(result.inserted_id)
            await db.log_events.update_many(
                {"source_ip": source_ip},
                {"$set": {"incident_id": incident_id}},
            )
            logger.info(f"[Correlation R5] VT-malicious incident for {source_ip}")
        return

    # R1: Multi-technique attack from same IP
    recent_10m = await _get_recent_events(source_ip, minutes=10)
    techniques_seen = {e.get("mitre_technique_id") for e in recent_10m if e.get("mitre_technique_id")}
    if len(techniques_seen) >= 3 and not await _incident_exists_for_ip(source_ip):
        doc = _build_incident_doc(
            title=f"Multi-Technique Attack: {source_ip}",
            description=f"Source IP {source_ip} used {len(techniques_seen)} distinct MITRE "
                        f"techniques in 10 minutes: {', '.join(techniques_seen)}.",
            severity="high",
            events=recent_10m,
            rules_matched=["R1_multi_technique"],
        )
        result = await db.incidents.insert_one(doc)
        incident_id = str(result.inserted_id)
        await db.log_events.update_many(
            {"source_ip": source_ip, "label": {"$ne": "BENIGN"}},
            {"$set": {"incident_id": incident_id}},
        )
        logger.info(f"[Correlation R1] Multi-technique incident for {source_ip}")
        return

    # R2: DoS burst – ≥10 events in 60 seconds
    if technique_id in DOS_TECHNIQUES:
        recent_1m = await _get_recent_events(source_ip, minutes=1)
        if len(recent_1m) >= 10 and not await _incident_exists_for_ip(source_ip):
            doc = _build_incident_doc(
                title=f"DoS/DDoS Burst Detected from {source_ip}",
                description=f"{len(recent_1m)} DoS events from {source_ip} in 60 seconds.",
                severity="high",
                events=recent_1m,
                rules_matched=["R2_dos_burst"],
            )
            result = await db.incidents.insert_one(doc)
            logger.info(f"[Correlation R2] DoS burst incident for {source_ip}")
        return

    # R3: Brute force – ≥5 auth events in 120 seconds
    if technique_id in BRUTE_FORCE_TECHNIQUES:
        recent_2m = await _get_recent_events(source_ip, minutes=2)
        brute_events = [e for e in recent_2m if e.get("mitre_technique_id") in BRUTE_FORCE_TECHNIQUES]
        if len(brute_events) >= 5 and not await _incident_exists_for_ip(source_ip):
            doc = _build_incident_doc(
                title=f"Brute Force Detected from {source_ip}",
                description=f"{len(brute_events)} brute-force attempts from {source_ip} in 120s.",
                severity="high",
                events=brute_events,
                rules_matched=["R3_brute_force"],
            )
            result = await db.incidents.insert_one(doc)
            logger.info(f"[Correlation R3] Brute-force incident for {source_ip}")
