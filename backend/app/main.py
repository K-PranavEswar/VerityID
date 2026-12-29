import os
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Depends
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .database import initialize_schema
from .routers import (
    auth,
    auth_security,
    behavior,
    blockchain,
    credentials,
    datasets,
    identity_status,
    integration,
    onboarding,
    ml,
    workspace,
    zk,
)


@asynccontextmanager
async def lifespan(_):
    initialize_schema()
    from .database import Session
    from .services.zk_service import register_circuits

    with Session() as db:
        register_circuits(db)
    from .services.credential_service import worker

    stop = threading.Event()
    thread = None
    if os.getenv("VERITY_BLOCKCHAIN_WORKER", "1") == "1":
        thread = threading.Thread(target=worker, args=(stop,), daemon=True)
        thread.start()
    from .services.integration_service import worker as integration_worker
    integration_thread = threading.Thread(target=integration_worker,args=(stop,),daemon=True) if os.getenv("VERITY_BLOCKCHAIN_WORKER","1")=="1" else None
    if integration_thread: integration_thread.start()
    try:
        yield
    finally:
        stop.set()
        if thread:
            thread.join(timeout=5)
        if integration_thread: integration_thread.join(timeout=5)


from .services.developer_tools import guard

app = FastAPI(title="VerityID", version="1.0", lifespan=lifespan, dependencies=[Depends(guard)])
app.include_router(auth.router)
app.include_router(auth_security.router)
app.include_router(behavior.router)
app.include_router(credentials.router)
app.include_router(blockchain.router)
app.include_router(zk.router)
app.include_router(identity_status.router)
app.include_router(integration.router)
app.include_router(onboarding.router)
app.include_router(workspace.router)
app.include_router(datasets.router)
app.include_router(ml.router)


@app.middleware("http")
async def requests(request: Request, call_next):
    if (
        request.url.path.startswith("/api/")
        and request.method not in ("GET", "HEAD", "OPTIONS")
        and request.headers.get("x-verity-request") != "1"
    ):
        return JSONResponse(
            {"detail": "Missing same-origin request header"}, status_code=403
        )
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.exception_handler(RequestValidationError)
async def invalid(_, exc):
    return JSONResponse(
        {"detail": "; ".join(f"{e['loc'][-1]}: {e['msg']}" for e in exc.errors())},
        status_code=422,
    )
