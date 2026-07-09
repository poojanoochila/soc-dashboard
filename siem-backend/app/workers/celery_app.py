"""
Celery Worker App
─────────────────
Async tasks for long-running operations:
  - CICIDS file ingestion
  - Batch VT enrichment
  - Correlation sweep
"""

import asyncio
from celery import Celery
from celery.utils.log import get_task_logger
from app.core.config import settings

logger = get_task_logger(__name__)

celery_app = Celery(
    "siem",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    result_expires=3600,
)


def _run_async(coro):
    """Run an async coroutine from sync Celery task."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@celery_app.task(bind=True, name="tasks.ingest_cicids_file")
def ingest_cicids_file(self, filepath: str, sample_size: int = 0):
    """
    Ingest a single CICIDS CSV file into MongoDB.
    sample_size=0 means ingest all rows.
    """
    from app.core.database import connect_db, ensure_indexes
    from app.services.cicids_parser import stream_cicids_csv, estimate_row_count
    from app.services.ingestion_service import bulk_insert_events

    async def _run():
        await connect_db()
        await ensure_indexes()

        total_rows = estimate_row_count(filepath)
        logger.info(f"Ingesting {filepath} (~{total_rows} rows)")

        inserted = 0
        processed = 0
        chunk_num = 0

        for chunk in stream_cicids_csv(filepath, chunk_size=500):
            if sample_size > 0 and processed >= sample_size:
                break

            batch = chunk
            if sample_size > 0:
                remaining = sample_size - processed
                batch = chunk[:remaining]

            count = await bulk_insert_events(batch)
            inserted += count
            processed += len(batch)
            chunk_num += 1

            # Update task progress
            progress = (processed / total_rows * 100) if total_rows > 0 else 0
            self.update_state(
                state="PROGRESS",
                meta={
                    "processed": processed,
                    "inserted": inserted,
                    "progress": round(progress, 1),
                    "filepath": filepath,
                },
            )

        return {
            "filepath": filepath,
            "total_processed": processed,
            "total_inserted": inserted,
            "status": "complete",
        }

    return _run_async(_run())


@celery_app.task(bind=True, name="tasks.ingest_all_cicids")
def ingest_all_cicids(self, data_path: str = None, sample_per_file: int = 5000):
    """Ingest all CICIDS CSV files found in data_path."""
    from app.core.config import settings as cfg
    from app.services.cicids_parser import get_cicids_files

    path = data_path or cfg.cicids_data_path
    files = get_cicids_files(path)

    if not files:
        return {"error": f"No CSV files found in {path}", "files": []}

    results = []
    for i, filepath in enumerate(files):
        self.update_state(
            state="PROGRESS",
            meta={
                "current_file": filepath,
                "file_index": i + 1,
                "total_files": len(files),
                "progress": round((i / len(files)) * 100, 1),
            },
        )
        result = ingest_cicids_file.apply(args=[filepath, sample_per_file])
        results.append(result.result if result.result else {"filepath": filepath, "error": "failed"})

    return {
        "files_processed": len(files),
        "results": results,
        "status": "complete",
    }


@celery_app.task(bind=True, name="tasks.enrich_pending_events")
def enrich_pending_events(self, limit: int = 100):
    """Run VT enrichment on un-enriched attack events."""
    from app.core.database import connect_db, get_db
    from app.services.virustotal_service import check_ip, compute_vt_risk_score

    async def _run():
        await connect_db()
        db = get_db()

        cursor = db.log_events.find(
            {"vt_enriched": False, "label": {"$ne": "BENIGN"}},
            limit=limit,
        )
        events = await cursor.to_list(length=limit)
        enriched = 0

        for event in events:
            src_vt = await check_ip(event.get("source_ip", ""))
            dst_vt = await check_ip(event.get("dest_ip", ""))

            update = {"vt_enriched": True}
            if src_vt:
                update["vt_source_ip_score"] = compute_vt_risk_score(src_vt)
            if dst_vt:
                update["vt_dest_ip_score"] = compute_vt_risk_score(dst_vt)

            await db.log_events.update_one(
                {"_id": event["_id"]},
                {"$set": update},
            )
            enriched += 1

        return {"enriched": enriched, "total": len(events)}

    return _run_async(_run())


@celery_app.task(name="tasks.run_correlation_sweep")
def run_correlation_sweep():
    """Re-run correlation on recent unresolved events."""
    from app.core.database import connect_db, get_db
    from app.services.correlation_engine import correlate_event
    from datetime import datetime, timedelta

    async def _run():
        await connect_db()
        db = get_db()
        since = datetime.utcnow() - timedelta(hours=1)
        cursor = db.log_events.find(
            {
                "label": {"$ne": "BENIGN"},
                "incident_id": None,
                "timestamp": {"$gte": since},
            },
            limit=500,
        )
        events = await cursor.to_list(length=500)
        for event in events:
            await correlate_event(event)
        return {"correlated": len(events)}

    return _run_async(_run())
