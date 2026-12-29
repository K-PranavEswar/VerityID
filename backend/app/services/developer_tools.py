import os

from fastapi import HTTPException, Request


def enabled():
    return os.getenv("VERITY_DEVELOPER_TOOLS", "0") == "1"


async def guard(request: Request):
    path = request.url.path
    advanced = path.startswith(
        (
            "/api/datasets/",
            "/api/ml/train",
            "/api/ml/model/",
            "/api/behavior/model/",
            "/api/zk/demo/",
            "/api/behavior/simulate",
            "/api/behavior/policy",
        )
    ) or (
        request.method not in ("GET", "HEAD")
        and path.startswith("/api/zk/applications")
    )
    if advanced and not enabled():
        raise HTTPException(403, "Developer tools are disabled on this server")
