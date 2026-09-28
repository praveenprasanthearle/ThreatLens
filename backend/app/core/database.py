import logging
from typing import Optional
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from app.core.config import settings

logger = logging.getLogger("threatlens.db")

class Database:
    client: Optional[AsyncIOMotorClient] = None
    db: Optional[AsyncIOMotorDatabase] = None
    is_mock: bool = False

db_manager = Database()

async def connect_to_mongo():
    logger.info(f"Connecting to MongoDB at {settings.MONGODB_URL}...")
    try:
        client = AsyncIOMotorClient(
            settings.MONGODB_URL,
            serverSelectionTimeoutMS=2000,
            connectTimeoutMS=2000,
        )
        await client.admin.command('ping')
        db_manager.client = client
        db_manager.db = client[settings.MONGODB_DB_NAME]
        db_manager.is_mock = False
        logger.info(f"Successfully connected to live MongoDB database '{settings.MONGODB_DB_NAME}'")
    except Exception as e:
        if settings.ENVIRONMENT == "production":
            logger.critical(
                f"FATAL: Production mode active and live MongoDB is unreachable at {settings.MONGODB_URL}. "
                f"In-memory mock fallback is strictly forbidden in production to prevent silent data loss. Error: {e}"
            )
            raise ConnectionError(
                f"Production MongoDB connection failed at {settings.MONGODB_URL}. "
                f"Ensure MONGODB_URL is configured and the database cluster is reachable. Details: {e}"
            )
        logger.warning(
            f"Live MongoDB instance not available at {settings.MONGODB_URL} ({e}). "
            f"Activating high-performance in-memory MongoDB engine for seamless development/testing."
        )
        try:
            from mongomock_motor import AsyncMongoMockClient
            mock_client = AsyncMongoMockClient()
            db_manager.client = mock_client
            db_manager.db = mock_client[settings.MONGODB_DB_NAME]
            db_manager.is_mock = True
            logger.info(f"Embedded MongoDB mock engine initialized for database '{settings.MONGODB_DB_NAME}'")
        except Exception as mock_err:
            logger.error(f"Failed to initialize database fallback: {mock_err}")
            raise mock_err

    await init_db_indexes()


async def init_db_indexes():
    if db_manager.db is None:
        return
    try:
        db = db_manager.db
        await db.users.create_index("email", unique=True)
        await db.investigations.create_index("id", unique=True)
        await db.investigations.create_index("user_id")
        await db.investigations.create_index("created_at")
        await db.evidence.create_index("investigation_id")
        await db.evidence.create_index("sha256_hash")
        await db.findings.create_index("investigation_id")
        await db.audit_logs.create_index("timestamp")
        logger.info("MongoDB indexes verified successfully.")
    except Exception as e:
        logger.warning(f"Index creation notice: {e}")


async def close_mongo_connection():
    if db_manager.client:
        logger.info("Closing MongoDB connection...")
        db_manager.client.close()
        logger.info("MongoDB connection closed.")


def get_database() -> AsyncIOMotorDatabase:
    if db_manager.db is None:
        if settings.ENVIRONMENT == "production":
            raise RuntimeError(
                "Database connection is uninitialized. Verify MongoDB service is running and connected."
            )
        # Gracefully auto-initialize mock client if not yet connected in dev/test
        from mongomock_motor import AsyncMongoMockClient
        mock_client = AsyncMongoMockClient()
        db_manager.client = mock_client
        db_manager.db = mock_client[settings.MONGODB_DB_NAME]
        db_manager.is_mock = True
    return db_manager.db
