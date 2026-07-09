from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field
from enum import Enum


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


# ─── Log Event ───────────────────────────────────────────────────────────────

class LogEventCreate(BaseModel):
    timestamp: Optional[datetime] = None
    source_ip: str
    dest_ip: str
    source_port: Optional[int] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None
    flow_duration: Optional[float] = None
    total_fwd_packets: Optional[int] = None
    total_bwd_packets: Optional[int] = None
    flow_bytes_per_sec: Optional[float] = None
    flow_packets_per_sec: Optional[float] = None
    label: Optional[str] = "BENIGN"
    raw_features: Optional[Dict[str, Any]] = {}


class LogEventOut(BaseModel):
    id: str
    timestamp: datetime
    source_ip: str
    dest_ip: str
    source_port: Optional[int]
    dest_port: Optional[int]
    protocol: Optional[str]
    label: str
    severity: SeverityLevel
    mitre_tactic: Optional[str]
    mitre_technique: Optional[str]
    mitre_technique_id: Optional[str]
    vt_source_ip_score: Optional[int]
    vt_dest_ip_score: Optional[int]
    vt_enriched: bool
    processed: bool
    incident_id: Optional[str]
    created_at: datetime


# ─── Incident ─────────────────────────────────────────────────────────────────

class IncidentCreate(BaseModel):
    title: str
    description: str
    severity: SeverityLevel
    related_event_ids: List[str] = []


class IncidentUpdate(BaseModel):
    status: Optional[IncidentStatus] = None
    assignee: Optional[str] = None
    notes: Optional[str] = None
    severity: Optional[SeverityLevel] = None


class IncidentOut(BaseModel):
    id: str
    title: str
    description: str
    severity: SeverityLevel
    status: IncidentStatus
    confidence_score: float
    related_event_ids: List[str]
    mitre_techniques: List[str]
    source_ips: List[str]
    dest_ips: List[str]
    assignee: Optional[str]
    notes: Optional[str]
    created_at: datetime
    updated_at: datetime


# ─── VirusTotal ───────────────────────────────────────────────────────────────

class VTResult(BaseModel):
    indicator: str
    indicator_type: str  # "ip" or "domain"
    malicious: int
    suspicious: int
    harmless: int
    undetected: int
    total_engines: int
    reputation: int
    cached: bool
    cached_at: Optional[datetime]


# ─── Auth ─────────────────────────────────────────────────────────────────────

class Token(BaseModel):
    access_token: str
    token_type: str
    username: str
    role: str


class TokenData(BaseModel):
    username: Optional[str] = None


# ─── Dashboard Stats ──────────────────────────────────────────────────────────

class DashboardStats(BaseModel):
    total_events: int
    events_last_24h: int
    critical_events: int
    high_events: int
    medium_events: int
    low_events: int
    open_incidents: int
    total_incidents: int
    top_source_ips: List[Dict[str, Any]]
    top_attack_types: List[Dict[str, Any]]
    mitre_heatmap: List[Dict[str, Any]]
    events_over_time: List[Dict[str, Any]]
    vt_flagged_ips: int


# ─── Ingestion ────────────────────────────────────────────────────────────────

class IngestionResponse(BaseModel):
    task_id: str
    message: str
    estimated_events: Optional[int] = None


class IngestionStatus(BaseModel):
    task_id: str
    status: str
    progress: Optional[float] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


# ─── Pagination ───────────────────────────────────────────────────────────────

class PaginatedResponse(BaseModel):
    items: List[Any]
    total: int
    page: int
    page_size: int
    pages: int
