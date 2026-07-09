import os
import shutil
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Query
from app.core.security import get_current_user, require_admin
from app.core.config import settings
from app.workers.celery_app import (
    ingest_cicids_file,
    ingest_all_cicids,
    enrich_pending_events,
    run_correlation_sweep,
)
from app.models.schemas import IngestionResponse, IngestionStatus

router = APIRouter(prefix="/ingest", tags=["ingestion"])


@router.post("/cicids/file", response_model=IngestionResponse)
async def trigger_cicids_file(
    filename: str = Query(..., description="Filename in the cicids data directory"),
    sample_size: int = Query(0, description="0 = all rows, N = first N rows"),
    current_user: dict = Depends(require_admin),
):
    """Trigger async ingestion of a specific CICIDS CSV file."""
    filepath = os.path.join(settings.cicids_data_path, filename)
    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail=f"File not found: {filepath}")

    task = ingest_cicids_file.delay(filepath, sample_size)
    return IngestionResponse(
        task_id=task.id,
        message=f"Ingestion started for {filename}",
    )


@router.post("/cicids/all", response_model=IngestionResponse)
async def trigger_all_cicids(
    sample_per_file: int = Query(5000, description="Max rows per file (0 = all)"),
    current_user: dict = Depends(require_admin),
):
    """Trigger async ingestion of ALL CICIDS CSVs."""
    task = ingest_all_cicids.delay(settings.cicids_data_path, sample_per_file)
    return IngestionResponse(
        task_id=task.id,
        message="Full CICIDS dataset ingestion started",
    )


@router.post("/cicids/upload", response_model=IngestionResponse)
async def upload_cicids_csv(
    file: UploadFile = File(...),
    sample_size: int = Query(5000),
    current_user: dict = Depends(require_admin),
):
    """Upload a CICIDS CSV file and immediately ingest it."""
    if not file.filename.endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV files accepted")

    save_path = os.path.join(settings.cicids_data_path, file.filename)
    os.makedirs(settings.cicids_data_path, exist_ok=True)

    with open(save_path, "wb") as f:
        shutil.copyfileobj(file.file, f)

    task = ingest_cicids_file.delay(save_path, sample_size)
    return IngestionResponse(
        task_id=task.id,
        message=f"File uploaded and ingestion started: {file.filename}",
    )


@router.get("/status/{task_id}", response_model=IngestionStatus)
async def get_task_status(
    task_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Poll the status of an async ingestion task."""
    from celery.result import AsyncResult
    from app.workers.celery_app import celery_app

    result = AsyncResult(task_id, app=celery_app)

    if result.state == "PENDING":
        return IngestionStatus(task_id=task_id, status="pending")
    elif result.state == "PROGRESS":
        return IngestionStatus(
            task_id=task_id,
            status="progress",
            progress=result.info.get("progress"),
            result=result.info,
        )
    elif result.state == "SUCCESS":
        return IngestionStatus(
            task_id=task_id,
            status="success",
            progress=100.0,
            result=result.result,
        )
    elif result.state == "FAILURE":
        return IngestionStatus(
            task_id=task_id,
            status="failure",
            error=str(result.info),
        )
    else:
        return IngestionStatus(task_id=task_id, status=result.state)


@router.post("/enrich")
async def trigger_enrichment(
    limit: int = Query(100, le=500),
    current_user: dict = Depends(require_admin),
):
    """Trigger VT enrichment on pending events."""
    task = enrich_pending_events.delay(limit)
    return {"task_id": task.id, "message": f"Enrichment started for up to {limit} events"}


@router.post("/correlate")
async def trigger_correlation(
    current_user: dict = Depends(require_admin),
):
    """Trigger a correlation sweep on recent events."""
    task = run_correlation_sweep.delay()
    return {"task_id": task.id, "message": "Correlation sweep started"}


@router.get("/files")
async def list_cicids_files(
    current_user: dict = Depends(get_current_user),
):
    """List all CICIDS CSV files available for ingestion."""
    path = settings.cicids_data_path
    if not os.path.exists(path):
        return {"files": [], "path": path}

    files = []
    for fname in os.listdir(path):
        if fname.endswith(".csv"):
            fpath = os.path.join(path, fname)
            size_mb = os.path.getsize(fpath) / (1024 * 1024)
            files.append({"name": fname, "size_mb": round(size_mb, 2), "path": fpath})

    return {"files": files, "path": path}
