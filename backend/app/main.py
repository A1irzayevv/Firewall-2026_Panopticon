"""FastAPI entrypoint: `uvicorn app.main:app --reload`."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.auth import router as auth_router
from app.api.scans import router as scans_router
from app.core.auth import ensure_admin
from app.core.config import settings
from app.core.logging import setup_logging
from app.db import ScanDB


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    setup_logging()
    settings.ensure_dirs()
    app.state.db = ScanDB(settings.db_path)
    ensure_admin(app.state.db)
    yield


app = FastAPI(title="Panopticon", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    # https://localhost is the Caddy front door; the Vite origins are for non-Docker development
    allow_origins=["https://localhost", "http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(auth_router)
app.include_router(scans_router)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
