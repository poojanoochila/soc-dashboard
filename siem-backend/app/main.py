from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from loguru import logger

from app.core.config import settings
from app.core.database import connect_db, close_db, ensure_indexes
from app.api.routes import auth, events, incidents, ingestion, dashboard, virustotal


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    logger.info(f"Starting SIEM API [{settings.app_env}]")
    await connect_db()
    await ensure_indexes()
    yield
    # Shutdown
    await close_db()
    logger.info("SIEM API shutdown complete.")


app = FastAPI(
    title="SIEM Log Analysis API",
    description=(
        "Full-stack SIEM backend with MITRE ATT&CK mapping, "
        "VirusTotal enrichment, and automated correlation engine. "
        "Built on CICIDS2017 dataset."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# ── CORS ──────────────────────────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:5173", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routes ────────────────────────────────────────────────────────────────────
app.include_router(auth.router, prefix="/api/v1")
app.include_router(events.router, prefix="/api/v1")
app.include_router(incidents.router, prefix="/api/v1")
app.include_router(ingestion.router, prefix="/api/v1")
app.include_router(dashboard.router, prefix="/api/v1")
app.include_router(virustotal.router, prefix="/api/v1")


@app.get("/")
async def root():
    return {
        "service": "SIEM Log Analysis API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/api/v1/dashboard/health",
    }
