from contextlib import asynccontextmanager
from pathlib import Path
import asyncio
import logging
import os
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

from app.config import Settings
from app.pool import DynamicProxyPool


class FeedbackBody(BaseModel):
    proxy: str
    ok: bool
    target: str | None = None
    latency_ms: int | None = None
    reason: str = ""


def _extract_token(request: Request) -> str:
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    if auth:
        return auth
    return request.headers.get("x-api-key", "").strip()


def create_app(settings: Settings | None = None, start_background: bool = True) -> FastAPI:
    cfg = settings or Settings.from_env()
    logging.basicConfig(
        level=getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        pool = DynamicProxyPool(cfg)
        await pool.load()
        app.state.pool = pool
        tasks = []
        if start_background and not os.getenv("PYTEST_CURRENT_TEST"):
            tasks.append(asyncio.create_task(pool.harvest_loop()))
            tasks.append(asyncio.create_task(pool.recheck_loop()))
        yield
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        pool.shutdown()

    app = FastAPI(title="OpenProxyPool", version="1.0.0", lifespan=lifespan)
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

    @app.middleware("http")
    async def auth_middleware(request: Request, call_next):
        if request.method == "OPTIONS":
            return await call_next(request)
        path = request.url.path
        if path in ("/api/v1/harvest", "/api/v1/recheck") and cfg.admin_key:
            if _extract_token(request) != cfg.admin_key:
                return JSONResponse({"detail": "invalid admin key"}, status_code=401)
        elif path in ("/proxies.txt", "/api/v1/proxies", "/api/v1/proxy/next") and cfg.api_key:
            if _extract_token(request) != cfg.api_key:
                return JSONResponse({"detail": "invalid API key"}, status_code=401)
        return await call_next(request)

    def _pool(request: Request) -> DynamicProxyPool:
        return request.app.state.pool

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def dashboard():
        return HTMLResponse(
            Path(__file__).with_name("dashboard.html").read_text("utf-8"),
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/health")
    async def health(request: Request):
        st = _pool(request).stats()
        return {"status": "ok", **st}

    @app.get("/proxies.txt", response_class=PlainTextResponse)
    async def proxies_txt(
        request: Request,
        protocol: str = Query("all", description="all | http | socks5 | socks4 | comma-separated e.g. http,socks5"),
        target: str | None = Query(None, description="Optional configured target probe name"),
        max_latency: int | None = Query(None, ge=50, le=30000),
        min_score: float = Query(0.0, ge=0.0, le=100.0),
        limit: int = Query(0, ge=0, description="0 = return all matching proxies"),
        format: str = Query("uri", description="uri | hostport"),
    ):
        items = _pool(request).query(
            protocol=protocol,
            target=target,
            max_latency=max_latency,
            min_score=min_score,
            limit=limit,
        )
        if format == "hostport":
            lines = [f"{x['host']}:{x['port']}" for x in items]
        else:
            lines = [x["url"] for x in items]
        return PlainTextResponse("\n".join(lines) + ("\n" if lines else ""), headers={"Cache-Control": "no-store"})

    @app.get("/api/v1/proxies")
    async def api_proxies(
        request: Request,
        protocol: str = Query("all"),
        target: str | None = Query(None),
        max_latency: int | None = Query(None, ge=50, le=30000),
        min_score: float = Query(0.0, ge=0.0, le=100.0),
        limit: int = Query(0, ge=0, description="0 = return all matching proxies"),
    ):
        p = _pool(request)
        items = p.query(
            protocol=protocol,
            target=target,
            max_latency=max_latency,
            min_score=min_score,
            limit=limit,
        )
        return {"count": len(items), "stats": p.stats(), "proxies": items}

    @app.get("/api/v1/proxy/next")
    async def api_next_proxy(
        request: Request,
        protocol: str = Query("all"),
        target: str | None = Query(None),
        max_latency: int | None = Query(None, ge=50, le=30000),
        min_score: float = Query(0.0, ge=0.0, le=100.0),
        exclude: str = Query("", description="Comma-separated proxy URIs to exclude"),
    ):
        excl = {x.strip() for x in exclude.split(",") if x.strip()}
        chosen = await _pool(request).next_proxy(
            protocol=protocol,
            target=target,
            max_latency=max_latency,
            min_score=min_score,
            exclude=excl,
        )
        if not chosen:
            raise HTTPException(503, "no matching live proxy available")
        return chosen

    @app.get("/api/v1/sources")
    async def api_sources(request: Request):
        p = _pool(request)
        return {"sources": p.source_stats, "count": len(p.source_stats)}

    @app.post("/api/v1/feedback")
    async def api_feedback(body: FeedbackBody, request: Request):
        return await _pool(request).record_feedback(
            proxy_url=body.proxy,
            ok=body.ok,
            target=body.target,
            latency_ms=body.latency_ms,
            reason=body.reason,
        )

    @app.post("/api/v1/harvest")
    async def api_harvest(request: Request):
        p = _pool(request)
        if p.harvesting:
            return {"started": False, "reason": "harvest already running"}
        asyncio.create_task(p.harvest_once())
        return {"started": True}

    @app.post("/api/v1/recheck")
    async def api_recheck(request: Request):
        p = _pool(request)
        if p.rechecking:
            return {"started": False, "reason": "recheck already running"}
        asyncio.create_task(p.recheck_once())
        return {"started": True}

    return app
