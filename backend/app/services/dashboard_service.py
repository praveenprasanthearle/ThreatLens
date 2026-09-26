from datetime import datetime, timezone, timedelta
from typing import List, Optional
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.repositories.investigation_repository import InvestigationRepository
from app.schemas.dashboard import (
    DashboardStatsResponse,
    SecurityOverviewStats,
    ThreatDistributionItem,
    ThreatActivityPoint,
)
from app.schemas.investigation import InvestigationResponse


class DashboardService:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.db = db
        self.inv_repo = InvestigationRepository(db)

    async def get_stats(self, user_id: Optional[str] = None) -> DashboardStatsResponse:
        # Overview calculations
        total_emails = await self.db.evidence.count_documents({})
        if total_emails == 0:
            # If no direct evidence count, fallback to total investigations count
            total_emails = await self.inv_repo.count_investigations(user_id=user_id)

        # Count threats (severity in HIGH, CRITICAL, SUSPICIOUS)
        threats_detected = await self.db.investigations.count_documents(
            {"severity": {"$in": ["SUSPICIOUS", "HIGH", "CRITICAL"]}}
        )
        critical_threats = await self.db.investigations.count_documents(
            {"severity": "CRITICAL"}
        )
        open_investigations = await self.inv_repo.count_investigations(
            user_id=user_id, status="OPEN"
        )

        overview = SecurityOverviewStats(
            emails_analyzed=total_emails,
            threats_detected=threats_detected,
            critical_threats=critical_threats,
            open_investigations=open_investigations,
        )

        # Threat distribution
        dist_raw = await self.inv_repo.get_threat_distribution(user_id=user_id)
        categories = ["SAFE", "LOW", "SUSPICIOUS", "HIGH", "CRITICAL"]
        total_invs = sum(dist_raw.values()) or 1
        
        distribution = []
        for cat in categories:
            count = dist_raw.get(cat, 0)
            percentage = round((count / total_invs) * 100, 1)
            distribution.append(
                ThreatDistributionItem(
                    category=cat,
                    count=count,
                    percentage=percentage,
                )
            )

        # 7-day Activity timeline
        activity: List[ThreatActivityPoint] = []
        today = datetime.now(timezone.utc).date()
        for i in range(6, -1, -1):
            day = today - timedelta(days=i)
            day_start = datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc)
            day_end = datetime.combine(day, datetime.max.time(), tzinfo=timezone.utc)

            base_query = {"created_at": {"$gte": day_start, "$lte": day_end}}
            if user_id:
                base_query["user_id"] = user_id

            threats_count = await self.db.investigations.count_documents({
                **base_query,
                "severity": {"$in": ["SUSPICIOUS", "HIGH", "CRITICAL"]}
            })
            clean_count = await self.db.investigations.count_documents({
                **base_query,
                "severity": {"$in": ["SAFE", "LOW"]}
            })

            day_str = day.strftime("%b %d")
            activity.append(
                ThreatActivityPoint(
                    date=day_str,
                    threats_count=threats_count,
                    clean_count=clean_count,
                )
            )

        # Recent investigations
        recent_models = await self.inv_repo.list_investigations(user_id=user_id, limit=5)
        recent_responses = [InvestigationResponse(**m.model_dump()) for m in recent_models]

        return DashboardStatsResponse(
            overview=overview,
            distribution=distribution,
            activity=activity,
            recent_investigations=recent_responses,
        )
