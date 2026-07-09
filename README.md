# SIEM Log Analysis & SOC Dashboard

Python, React, VirusTotal API, MongoDB

This project delivers a full-stack SIEM platform for log ingestion, enrichment, correlation, and SOC dashboarding. It combines a FastAPI backend with a React frontend to ingest security telemetry, map behaviors to MITRE ATT&CK, enrich events with VirusTotal reputation data, and surface high-confidence incidents while reducing false positives.

- Built a full-stack log ingestion pipeline that maps behaviors to MITRE ATT&CK, enriches events via VirusTotal for IP/domain reputation, and applies automated correlation logic to surface high-confidence incidents and reduce false positives.
- Monitored and troubleshot alert pipelines, resolved problem tickets, and documented process improvements to improve SOC L1 triage efficiency — aligned with incident management and response practice.

Core capabilities include:
- **CICIDS2017** dataset ingestion pipeline
- **MITRE ATT&CK** mapping for all traffic labels
- **VirusTotal** IP/domain reputation enrichment
- **Automated Correlation Engine** (5 rules, confidence scoring)
- **FastAPI** REST API with JWT auth
- **Celery + Redis** for async processing
- **MongoDB** for log storage with TTL caching

---

## Architecture

```
CICIDS CSV ──► CICIDSParser ──► MITREMapper ──► VTEnrichment ──► MongoDB
                                                                      │
                                                              CorrelationEngine
                                                                      │
                                                                  Incidents
```

### Services
| Service | Port | Description |
|---------|------|-------------|
| FastAPI API | 8000 | Main REST API |
| MongoDB | 27017 | Log + incident storage |
| Redis | 6379 | Celery broker + VT cache |
| Celery Worker | — | Async ingestion tasks |
| Flower | 5555 | Task monitoring UI |

---

## Quick Start (Windows + Docker)

### Prerequisites
- Docker Desktop for Windows
- Git

### 1. Clone and configure
```bash
git clone <repo>
cd siem-backend
copy .env .env.local
```

Edit `.env` and set your **VirusTotal API key**:
```
VIRUSTOTAL_API_KEY=your_key_here
```
Get a free key at: https://www.virustotal.com/gui/sign-in

### 2. Start all services
```bash
docker compose up -d --build
```

Wait ~30 seconds for MongoDB to initialize, then:
```bash
docker compose logs api  # Check API is healthy
```

### 3. Access the API
- **API docs**: http://localhost:8000/docs
- **Flower** (task monitor): http://localhost:5555
- **Health check**: http://localhost:8000/api/v1/dashboard/health

### 4. Get auth token
```bash
curl -X POST http://localhost:8000/api/v1/auth/token \
  -d "username=admin&password=siem_admin_password" \
  -H "Content-Type: application/x-www-form-urlencoded"
```

---

## Loading CICIDS2017 Data

### Download the dataset
1. Go to: https://www.unb.ca/cic/datasets/ids-2017.html
2. Download the CSV files (e.g., `Monday-WorkingHours.pcap_ISCX.csv`)
3. Place them in the `data/cicids/` folder

### Ingest via API
```bash
# List available files
curl -H "Authorization: Bearer <token>" \
  http://localhost:8000/api/v1/ingest/files

# Ingest a specific file (sample: first 5000 rows)
curl -X POST -H "Authorization: Bearer <token>" \
  "http://localhost:8000/api/v1/ingest/cicids/file?filename=Monday-WorkingHours.pcap_ISCX.csv&sample_size=5000"

# Ingest all files
curl -X POST -H "Authorization: Bearer <token>" \
  "http://localhost:8000/api/v1/ingest/cicids/all?sample_per_file=5000"

# Check task status
curl -H "Authorization: Bearer <token>" \
  http://localhost:8000/api/v1/ingest/status/<task_id>
```

### Upload CSV directly
```bash
curl -X POST -H "Authorization: Bearer <token>" \
  -F "file=@data/cicids/Monday-WorkingHours.pcap_ISCX.csv" \
  "http://localhost:8000/api/v1/ingest/cicids/upload?sample_size=5000"
```

---

## API Reference

### Authentication
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/auth/token` | POST | Login, get JWT |
| `/api/v1/auth/me` | GET | Current user info |

### Events
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/events/` | GET | List events (paginated, filterable) |
| `/api/v1/events/{id}` | GET | Get single event |
| `/api/v1/events/` | POST | Ingest single event |
| `/api/v1/events/stats/label-distribution` | GET | Attack type breakdown |
| `/api/v1/events/stats/severity-over-time` | GET | Timeline data |

**Query params**: `severity`, `label`, `source_ip`, `mitre_technique_id`, `hours`, `page`, `page_size`

### Incidents
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/incidents/` | GET | List incidents (sorted by confidence) |
| `/api/v1/incidents/{id}` | GET | Get incident details |
| `/api/v1/incidents/{id}` | PATCH | Update status/assignee/notes |
| `/api/v1/incidents/{id}/events` | GET | Get linked events |

### Dashboard
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/dashboard/stats` | GET | Full stats: counts, top IPs, MITRE heatmap, timeline |
| `/api/v1/dashboard/mitre/techniques` | GET | All mapped MITRE techniques |
| `/api/v1/dashboard/health` | GET | Service health check |

### VirusTotal
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/vt/ip/{ip}` | GET | Look up IP reputation |
| `/api/v1/vt/domain/{domain}` | GET | Look up domain reputation |
| `/api/v1/vt/cache/stats` | GET | VT cache statistics |

---

## Correlation Engine Rules

| Rule | Condition | Severity |
|------|-----------|----------|
| **R1** | Same src IP uses ≥3 MITRE techniques in 10 min | High |
| **R2** | ≥10 DoS/DDoS events from same src IP in 60s | High |
| **R3** | ≥5 brute-force events from same src IP in 120s | High |
| **R4** | Any single critical-severity event | Critical |
| **R5** | VT-confirmed malicious IP (score ≥30) with attack traffic | High |

**Confidence Score** = weighted average of:
- Severity score (35%)
- VT risk score (25%)
- Event volume (20%)
- Rules matched (20%)

---

## MITRE ATT&CK Mappings

| CICIDS Label | Tactic | Technique | ID |
|---|---|---|---|
| DDoS | Impact | Network Denial of Service | T1498 |
| DoS Hulk | Impact | Network Denial of Service | T1498 |
| DoS GoldenEye | Impact | Network Denial of Service | T1498 |
| DoS slowloris | Impact | Endpoint Denial of Service | T1499 |
| PortScan | Discovery | Network Service Discovery | T1046 |
| FTP-Patator | Credential Access | Brute Force | T1110 |
| SSH-Patator | Credential Access | Brute Force | T1110 |
| Web Attack – XSS | Initial Access | Exploit Public-Facing Application | T1190 |
| Web Attack – SQL Injection | Initial Access | Exploit Public-Facing Application | T1190 |
| Bot | Command and Control | Application Layer Protocol | T1071 |
| Infiltration | Command and Control | Application Layer Protocol | T1071 |
| Heartbleed | Credential Access | Exploitation for Credential Access | T1212 |

---

## Development

### Run tests
```bash
docker compose exec api pytest tests/ -v
```

### View logs
```bash
docker compose logs -f api
docker compose logs -f worker
```

### Stop services
```bash
docker compose down
# With data wipe:
docker compose down -v
```

---

## Default Credentials

| User | Password | Role |
|------|----------|------|
| admin | siem_admin_password | admin |
| analyst | analyst123 | analyst |

**Change these in `.env` before production use.**
