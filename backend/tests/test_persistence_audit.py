import asyncio
import pytest
import httpx
from app.core.database import get_database, connect_to_mongo, close_mongo_connection
from app.repositories.investigation_repository import InvestigationRepository
from app.repositories.evidence_repository import EvidenceRepository
from app.repositories.finding_repository import FindingRepository
from app.repositories.user_repository import UserRepository
from app.models.investigation import InvestigationModel
from app.models.user import UserModel
from app.models.finding import FindingModel
from app.models.audit_log import AuditLogModel

async def test_database_persistence():
    print("=== [DATABASE AUDIT] Connecting to database ===")
    await connect_to_mongo()
    db = get_database()
    
    # 1. Check collections exist or can be queried
    collections = ["users", "investigations", "evidence", "findings", "indicators", "threat_intel", "reports", "audit_logs"]
    print("Verifying target collection schemas:")
    for col_name in collections:
        col = db[col_name]
        count = await col.count_documents({})
        print(f"  • Collection '{col_name}': {count} documents")

    # 2. Test User persistence
    user_repo = UserRepository(db)
    test_email = "persist.test@threatlens.sec"
    existing = await user_repo.get_by_email(test_email)
    if not existing:
        new_user = UserModel(
            id="USER-PERSIST-001",
            email=test_email,
            hashed_password="hashed_secret_pw",
            full_name="Persistence Tester",
            role="investigator",
        )
        created_user = await user_repo.create(new_user)
        print(f"Created user: {created_user.id} ({created_user.email})")
    
    fetched_user = await user_repo.get_by_email(test_email)
    assert fetched_user is not None, "Failed to persist/fetch user"
    print(f"Verified user persistence: {fetched_user.email}")

    # 3. Test Investigation persistence
    inv_repo = InvestigationRepository(db)
    test_inv = InvestigationModel(
        id="INV-PERSIST-9999",
        user_id=fetched_user.id,
        title="Persistent Case Verification",
        summary="Testing persistence integrity",
        threat_score=85,
        severity="CRITICAL",
        confidence=0.92,
        classification="PHISHING",
    )
    await inv_repo.create(test_inv)
    fetched_inv = await inv_repo.get_by_id("INV-PERSIST-9999")
    assert fetched_inv is not None, "Failed to persist/fetch investigation"
    assert fetched_inv.threat_score == 85
    print(f"Verified investigation persistence: {fetched_inv.id} (Score: {fetched_inv.threat_score})")

    # 4. Test Finding persistence
    finding_repo = FindingRepository(db)
    test_finding = FindingModel(
        id="FIND-PERSIST-001",
        investigation_id="INV-PERSIST-9999",
        type="LOOKALIKE_DOMAIN_DETECTED",
        severity="HIGH",
        confidence=0.95,
        evidence="micros0ft.com",
        explanation="Lookalike domain detected",
        source="DomainAnalyzer",
        related_indicators=["micros0ft.com"],
    )
    await finding_repo.create(test_finding)
    fetched_findings = await finding_repo.list_by_investigation("INV-PERSIST-9999")
    assert len(fetched_findings) >= 1, "Failed to persist/fetch finding"
    print(f"Verified finding persistence: {fetched_findings[0].id} ({fetched_findings[0].type})")

    # 5. Test Audit Log persistence
    audit_col = db["audit_logs"]
    await audit_col.insert_one({
        "id": "AUDIT-001",
        "action": "CASE_CREATED",
        "user_id": fetched_user.id,
        "investigation_id": "INV-PERSIST-9999",
        "details": "Persistence verification test",
    })
    audit_entry = await audit_col.find_one({"id": "AUDIT-001"})
    assert audit_entry is not None, "Failed to persist audit log"
    print(f"Verified audit log persistence: {audit_entry['action']} for {audit_entry['investigation_id']}")

    print("\n>>> ALL DATABASE PERSISTENCE CHECKS PASSED SUCCESSFULLY! <<<")
    await close_mongo_connection()


@pytest.mark.asyncio
async def test_production_database_guard(monkeypatch):
    from app.core.config import settings
    from app.core.database import db_manager, connect_to_mongo, get_database

    original_db = db_manager.db
    original_client = db_manager.client

    try:
        db_manager.db = None
        db_manager.client = None
        monkeypatch.setattr(settings, "ENVIRONMENT", "production")
        monkeypatch.setattr(settings, "MONGODB_URL", "mongodb://127.0.0.1:59999")

        with pytest.raises(ConnectionError) as exc_info:
            await connect_to_mongo()
        assert "Production MongoDB connection failed" in str(exc_info.value)

        # Test get_database guard in production
        db_manager.db = None
        with pytest.raises(RuntimeError) as r_info:
            get_database()
        assert "Database connection is uninitialized" in str(r_info.value)
    finally:
        db_manager.db = original_db
        db_manager.client = original_client


if __name__ == "__main__":
    asyncio.run(test_database_persistence())
