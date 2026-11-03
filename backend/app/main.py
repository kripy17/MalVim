"""MalVim Backend Application Entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .api.sessions import get_manager, router as sessions_router
from .api.system import router as system_router
from .api.vault import router as vault_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s) %(message)s",
)
logger = logging.getLogger("malvim.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("MalVim API Gateway starting up...")
    yield
    logger.info("MalVim API Gateway shutting down. Cleaning up hypervisor sessions...")
    manager = get_manager()
    await manager.shutdown_all()


app = FastAPI(
    title="OpenWare Dynamic Malware Analysis Workbench API",
    version="0.1.0",
    description="Interactive offline-first malware analysis workbench API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(sessions_router, prefix="/api/v1")
app.include_router(vault_router, prefix="/api/v1")
app.include_router(system_router, prefix="/api/v1")


@app.get("/health")
async def health_check():
    return {"status": "ok", "service": "openware-api"}
