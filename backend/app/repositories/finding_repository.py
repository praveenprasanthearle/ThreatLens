from typing import List, Optional
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.models.finding import FindingModel


class FindingRepository:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.collection = db.findings

    async def create(self, finding: FindingModel) -> FindingModel:
        doc = finding.model_dump()
        await self.collection.insert_one(doc)
        return finding

    async def create_many(self, findings: List[FindingModel]) -> List[FindingModel]:
        if not findings:
            return []
        docs = [f.model_dump() for f in findings]
        await self.collection.insert_many(docs)
        return findings

    async def list_by_investigation(
        self,
        investigation_id: str,
        severity: Optional[str] = None,
    ) -> List[FindingModel]:
        query = {"investigation_id": investigation_id}
        if severity:
            query["severity"] = severity.upper()

        cursor = self.collection.find(query).sort("confidence", -1)
        items = []
        async for doc in cursor:
            if "_id" in doc:
                del doc["_id"]
            items.append(FindingModel(**doc))
        return items

    async def count_by_investigation(self, investigation_id: str) -> int:
        return await self.collection.count_documents({"investigation_id": investigation_id})

    async def delete_by_investigation(self, investigation_id: str) -> int:
        result = await self.collection.delete_many({"investigation_id": investigation_id})
        return result.deleted_count
