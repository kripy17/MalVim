"""MalVim Backend Application Entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from starlette.staticfiles import StaticFiles

from .core.auth import User, require_analyst
from .core.config import settings
from .api.analysis import botnet_router, purple_router, router as analysis_router
from .api.cluster import router as cluster_router
from .api.intel import router as intel_router
from .api.sessions import get_manager, router as sessions_router, ws_router as sessions_ws_router
from .api.system import evaluate_readiness, render_prometheus_metrics, router as system_router
from .api.vault import router as vault_router
from .cluster.task_queue import global_task_worker

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] (%(name)s) %(message)s",
)
logger = logging.getLogger("malvim.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("MalVim API Gateway starting up...")
    manager = get_manager()
    try:
        rec = await manager.reconcile_orphaned_sessions()
        if rec.get("reconciled_count", 0) > 0:
            logger.info("Startup active_sessions reconciliation summary: %s", rec)
    except Exception as rec_err:
        logger.warning("Startup active_sessions reconciliation skipped: %s", rec_err)
    global_task_worker.start()
    yield
    logger.info("MalVim API Gateway shutting down. Cleaning up hypervisor sessions...")
    await global_task_worker.stop()
    await manager.shutdown_all()


app = FastAPI(
    title="OpenWare Dynamic Malware Analysis Workbench API",
    version="0.1.0",
    description="Interactive offline-first malware analysis workbench API.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(FileNotFoundError)
async def file_not_found_handler(_request, exc):
    return JSONResponse(
        status_code=404,
        content={"detail": str(exc), "error": "Not Found", "code": "FILE_NOT_FOUND"},
    )


@app.exception_handler(KeyError)
async def key_error_handler(_request, exc):
    return JSONResponse(
        status_code=400,
        content={"detail": f"Missing key: {exc}", "error": "Bad Request", "code": "KEY_ERROR"},
    )


@app.exception_handler(ValueError)
async def value_error_handler(_request, exc):
    return JSONResponse(
        status_code=400,
        content={"detail": str(exc), "error": "Bad Request", "code": "VALUE_ERROR"},
    )

app.include_router(sessions_router, prefix="/api/v1")
app.include_router(sessions_ws_router, prefix="/api/v1")
app.include_router(analysis_router, prefix="/api/v1")
app.include_router(purple_router, prefix="/api/v1")
app.include_router(botnet_router, prefix="/api/v1")
app.include_router(vault_router, prefix="/api/v1")
app.include_router(intel_router, prefix="/api/v1")
app.include_router(cluster_router, prefix="/api/v1")
app.include_router(system_router, prefix="/api/v1")


@app.api_route("/health", methods=["GET", "HEAD"])
@app.api_route("/api/health", methods=["GET", "HEAD"])
async def health_check():
    return {"status": "ok", "service": "openware-api"}


@app.api_route("/ready", methods=["GET", "HEAD"])
async def readiness_check():
    """Unauthenticated deep readiness probe (DB responsiveness, writable sessions_dir, QEMU binary)."""
    code, payload = evaluate_readiness()
    return JSONResponse(status_code=code, content=payload)


@app.get("/metrics")
async def prometheus_metrics(_user: User = Depends(require_analyst)):
    """Authenticated Prometheus text exposition metrics endpoint (zero external dependencies)."""
    return Response(
        content=render_prometheus_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


DIST_DIR = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
assets_dir = DIST_DIR / "assets"
assets_dir.mkdir(parents=True, exist_ok=True)
app.mount("/assets", StaticFiles(directory=str(assets_dir), check_dir=False), name="assets")


@app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
@app.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False)
async def serve_spa(full_path: str = ""):
    if (
        full_path == "api"
        or full_path.startswith("api/")
        or full_path == "health"
        or full_path in ("ready", "metrics")
        or full_path.startswith("ws")
        or full_path in ("docs", "openapi.json", "redoc")
    ):
        raise HTTPException(status_code=404, detail="Not Found")

    target_file = DIST_DIR / full_path
    if full_path and target_file.is_file():
        return FileResponse(target_file)

    index_file = DIST_DIR / "index.html"
    if index_file.is_file():
        return FileResponse(index_file)

    return {"detail": "Frontend dist not built. Run 'npm --prefix frontend run build' first."}
