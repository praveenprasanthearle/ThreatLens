import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.database import connect_to_mongo, close_mongo_connection
from app.api.auth import router as auth_router
from app.api.investigations import router as investigations_router
from app.api.dashboard import router as dashboard_router
from app.api.scanner import router as scanner_router
from app.api.intel import router as intel_router
from app.api.health import router as health_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("threatlens")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing ThreatLens backend subsystems...")
    await connect_to_mongo()
    yield
    logger.info("Shutting down ThreatLens backend subsystems...")
    await close_mongo_connection()


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="ThreatLens — AI-Powered Email Threat Detection & Digital Forensic Investigation Platform API",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Exception handling
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception on {request.method} {request.url.path}: {exc}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal forensic processing error occurred. Please check server logs."},
    )

# Include API routers
app.include_router(health_router)
app.include_router(auth_router, prefix=settings.API_V1_STR)
app.include_router(investigations_router, prefix=settings.API_V1_STR)
app.include_router(dashboard_router, prefix=settings.API_V1_STR)
app.include_router(scanner_router, prefix=settings.API_V1_STR)
app.include_router(intel_router, prefix=settings.API_V1_STR)


@app.get("/")
async def root():
    return {
        "platform": "ThreatLens",
        "role": "AI-Powered Email Threat Detection & Digital Forensics Investigation Platform",
        "docs": "/docs",
        "health": "/health",
    }
