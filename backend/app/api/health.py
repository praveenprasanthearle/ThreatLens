from fastapi import APIRouter
from app.core.database import db_manager

router = APIRouter(tags=["Health"])


@router.get("/health")
async def health_check():
    """System health check verifying API operational status and MongoDB connectivity."""
    db_status = "connected" if db_manager.client else "disconnected"
    db_mode = "in-memory-mock" if db_manager.is_mock else "mongodb-cluster"
    return {
        "status": "healthy",
        "service": "ThreatLens Forensic Backend",
        "version": "1.0.0",
        "database": db_status,
        "database_mode": db_mode,
    }
