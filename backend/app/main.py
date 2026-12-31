"""Evidentia API entry point."""
import logging
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError

from app.api import accounts, cases, datasets, investigation, system
from app.config import get_settings
from app.database.session import init_db
from app.detection import ml_detector

log = logging.getLogger("evidentia")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    # The first start trains the model (about 15 s). A thread lets the API come up meanwhile.
    threading.Thread(target=ml_detector.load, daemon=True).start()
    yield


app = FastAPI(title="Evidentia", version="1.1.0", lifespan=lifespan)
ALLOWED_ORIGINS = [o.strip() for o in get_settings().cors_origins.split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=ALLOWED_ORIGINS,
                   allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # Without this check, any website open in the same browser could post data to a local, unauthenticated server.
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD", "OPTIONS") and origin and origin not in ALLOWED_ORIGINS:
        response = JSONResponse({"detail": f"Requests from {origin[:100]} are not allowed. Add it to EVIDENTIA_CORS_ORIGINS if it is yours."}, 403)
    else:
        response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(OperationalError)
async def database_down(_: Request, exc: OperationalError):
    log.error("Database error: %s", exc.orig)
    return JSONResponse({"detail": "The database is not reachable. Check that PostgreSQL is running."}, 503)


@app.exception_handler(Exception)
async def unexpected(request: Request, exc: Exception):
    log.exception("Unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
    return JSONResponse({"detail": "Something went wrong on the server. The details are in the server log."}, 500)


for r in (accounts.router, cases.router, datasets.router, datasets.events_router, investigation.router, system.router):
    app.include_router(r, prefix="/api/v1")
