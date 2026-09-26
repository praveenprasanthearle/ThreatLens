import uuid
from datetime import datetime, timezone
from typing import List, Optional
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.models.evidence import EvidenceModel


class EvidenceRepository:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.collection = db.evidence
        self.inv_collection = db.investigations

    async def create(self, evidence: EvidenceModel) -> EvidenceModel:
        doc = evidence.model_dump()
        await self.collection.insert_one(doc)
        # Update investigation evidence count
        await self.inv_collection.update_one(
            {"id": evidence.investigation_id},
            {
                "$inc": {"evidence_count": 1},
                "$set": {"updated_at": datetime.now(timezone.utc)},
            }
        )
        return evidence

    async def get_by_id(self, evidence_id: str) -> Optional[EvidenceModel]:
        doc = await self.collection.find_one({"id": evidence_id})
        if doc:
            if "_id" in doc:
                del doc["_id"]
            return EvidenceModel(**doc)
        return None

    async def list_by_investigation(self, investigation_id: str) -> List[EvidenceModel]:
        cursor = self.collection.find({"investigation_id": investigation_id}).sort("created_at", -1)
        items = []
        async for doc in cursor:
            if "_id" in doc:
                del doc["_id"]
            items.append(EvidenceModel(**doc))
        return items

    async def count_by_investigation(self, investigation_id: str) -> int:
        return await self.collection.count_documents({"investigation_id": investigation_id})
