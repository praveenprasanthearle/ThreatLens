from datetime import datetime, timezone
from typing import List, Optional
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.models.investigation import InvestigationModel


class InvestigationRepository:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.collection = db.investigations

    async def get_next_investigation_id(self) -> str:
        count = await self.collection.count_documents({})
        year = datetime.now(timezone.utc).year
        return f"INV-{year}-{(count + 1):06d}"

    async def create(self, investigation: InvestigationModel) -> InvestigationModel:
        doc = investigation.model_dump()
        await self.collection.insert_one(doc)
        return investigation

    async def get_by_id(self, investigation_id: str) -> Optional[InvestigationModel]:
        doc = await self.collection.find_one({"id": investigation_id})
        if doc:
            if "_id" in doc:
                del doc["_id"]
            return InvestigationModel(**doc)
        return None

    async def list_investigations(
        self,
        user_id: Optional[str] = None,
        skip: int = 0,
        limit: int = 50,
        status: Optional[str] = None,
    ) -> List[InvestigationModel]:
        query = {}
        if user_id:
            query["user_id"] = user_id
        if status:
            query["status"] = status

        cursor = self.collection.find(query).sort("created_at", -1).skip(skip).limit(limit)
        items = []
        async for doc in cursor:
            if "_id" in doc:
                del doc["_id"]
            items.append(InvestigationModel(**doc))
        return items

    async def count_investigations(self, user_id: Optional[str] = None, status: Optional[str] = None) -> int:
        query = {}
        if user_id:
            query["user_id"] = user_id
        if status:
            query["status"] = status
        return await self.collection.count_documents(query)

    async def get_threat_distribution(self, user_id: Optional[str] = None) -> dict:
        query = {"user_id": user_id} if user_id else {}
        pipeline = [
            {"$match": query},
            {"$group": {"_id": "$severity", "count": {"$sum": 1}}}
        ]
        results = {}
        async for doc in self.collection.aggregate(pipeline):
            results[doc["_id"]] = doc["count"]
        return results

    async def delete_by_id(self, investigation_id: str) -> bool:
        result = await self.collection.delete_one({"id": investigation_id})
        return result.deleted_count > 0
