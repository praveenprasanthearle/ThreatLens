import pytest
from app.core.database import connect_to_mongo, close_mongo_connection, db_manager


@pytest.fixture(autouse=True)
async def setup_test_database():
    await connect_to_mongo()
    yield
    # Clean up test collections
    if db_manager.db is not None:
        try:
            await db_manager.db.users.delete_many({})
            await db_manager.db.investigations.delete_many({})
            await db_manager.db.evidence.delete_many({})
            await db_manager.db.findings.delete_many({})
            await db_manager.db.audit_logs.delete_many({})
        except Exception:
            pass
    await close_mongo_connection()
