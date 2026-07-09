from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from loguru import logger
from app.core.config import settings

_client: AsyncIOMotorClient | None = None


async def connect_db() -> None:
    global _client
    logger.info("Connecting to MongoDB...")
    _client = AsyncIOMotorClient(settings.mongo_url)
    # Ping to verify connection
    await _client.admin.command("ping")
    logger.info("MongoDB connected successfully.")


async def close_db() -> None:
    global _client
    if _client:
        _client.close()
        logger.info("MongoDB connection closed.")


def get_db() -> AsyncIOMotorDatabase:
    if _client is None:
        raise RuntimeError("Database not initialized. Call connect_db() first.")
    return _client[settings.mongo_db_name]


async def ensure_indexes() -> None:
    """Create all necessary indexes for performance."""
    db = get_db()

    # Log events indexes
    await db.log_events.create_index([("timestamp", -1)])
    await db.log_events.create_index([("severity", 1)])
    await db.log_events.create_index([("source_ip", 1)])
    await db.log_events.create_index([("dest_ip", 1)])
    await db.log_events.create_index([("mitre_technique_id", 1)])
    await db.log_events.create_index([("label", 1)])
    await db.log_events.create_index([("processed", 1)])
    await db.log_events.create_index(
        [("source_ip", 1), ("timestamp", -1)]
    )

    # Incidents indexes
    await db.incidents.create_index([("created_at", -1)])
    await db.incidents.create_index([("status", 1)])
    await db.incidents.create_index([("severity", 1)])
    await db.incidents.create_index([("confidence_score", -1)])

    # VT cache indexes
    await db.vt_cache.create_index([("indicator", 1)], unique=True)
    await db.vt_cache.create_index(
        [("cached_at", 1)], expireAfterSeconds=86400  # 24h TTL
    )

    # Users
    await db.users.create_index([("username", 1)], unique=True)

    logger.info("MongoDB indexes ensured.")
