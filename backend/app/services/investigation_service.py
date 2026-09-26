from typing import List, Optional
from fastapi import HTTPException, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.models.investigation import InvestigationModel
from app.models.audit_log import AuditLogModel
from app.schemas.investigation import InvestigationCreate, InvestigationResponse, InvestigationListResponse
from app.repositories.investigation_repository import InvestigationRepository


class InvestigationService:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.db = db
        self.inv_repo = InvestigationRepository(db)

    async def create_investigation(self, user_id: str, payload: InvestigationCreate) -> InvestigationResponse:
        inv_id = await self.inv_repo.get_next_investigation_id()
        new_inv = InvestigationModel(
            id=inv_id,
            title=payload.title,
            user_id=user_id,
            summary=payload.summary,
            status="OPEN",
            threat_score=0,
            severity="SAFE",
            confidence=0.0,
            classification="PENDING",
        )
        saved = await self.inv_repo.create(new_inv)

        # Audit log
        audit = AuditLogModel(
            user_id=user_id,
            action="CREATE_INVESTIGATION",
            resource_id=inv_id,
            details={"title": payload.title},
        )
        await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))

        return InvestigationResponse(**saved.model_dump())

    async def get_investigation(self, investigation_id: str, user_id: Optional[str] = None) -> InvestigationResponse:
        inv = await self.inv_repo.get_by_id(investigation_id)
        if not inv:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Investigation {investigation_id} not found.",
            )
        return InvestigationResponse(**inv.model_dump())

    async def list_investigations(
        self,
        user_id: Optional[str] = None,
        skip: int = 0,
        limit: int = 50,
        status_filter: Optional[str] = None,
    ) -> InvestigationListResponse:
        items = await self.inv_repo.list_investigations(user_id=user_id, skip=skip, limit=limit, status=status_filter)
        total = await self.inv_repo.count_investigations(user_id=user_id, status=status_filter)
        return InvestigationListResponse(
            total=total,
            items=[InvestigationResponse(**i.model_dump()) for i in items],
        )

    async def delete_investigation(self, investigation_id: str, user_id: str) -> bool:
        inv = await self.inv_repo.get_by_id(investigation_id)
        if not inv:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Investigation {investigation_id} not found.",
            )
        # Delete associated evidence and findings
        await self.db.evidence.delete_many({"investigation_id": investigation_id})
        await self.db.findings.delete_many({"investigation_id": investigation_id})
        success = await self.inv_repo.delete_by_id(investigation_id)
        
        # Audit log
        audit = AuditLogModel(
            user_id=user_id,
            action="DELETE_INVESTIGATION",
            resource_id=investigation_id,
        )
        await self.db.audit_logs.insert_one(audit.model_dump(by_alias=True, exclude_none=True))
        return success
