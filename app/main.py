"""FastAPI server: API, live WebSocket and dashboard.  Run:  python -m app.main"""
import asyncio
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import config, parsers
from .correlation import CorrelationEngine
from .db import Database
from .ingest import Pipeline, start_syslog

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
STATIC = Path(__file__).parent / "static"
clients = set()


async def broadcast(payload):
    for ws in list(clients):
        try:
            await asyncio.wait_for(ws.send_json(payload), timeout=2)
        except Exception:
            clients.discard(ws)


db = Database()
pipeline = Pipeline(db, CorrelationEngine(), broadcast)


@asynccontextmanager
async def lifespan(app):
    queue = asyncio.Queue(maxsize=10000)
    close = await start_syslog(queue)
    worker = asyncio.create_task(pipeline.worker(queue))

    async def retention():
        while True:
            deleted = db.purge(config.RETENTION_DAYS)
            if deleted:
                logging.info("Retention: deleted %d events older than %d days", deleted, config.RETENTION_DAYS)
            await asyncio.sleep(3600)
    cleaner = asyncio.create_task(retention())
    yield
    cleaner.cancel()
    close()
    worker.cancel()


app = FastAPI(title="Mini SIEM", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
async def index():
    return FileResponse(STATIC / "index.html")


@app.post("/api/events")
@app.post("/api/ingest/windows")  # same endpoint under the name used in the project plan
async def receive_events(request: Request, x_api_key: str = Header(default="")):
    if not secrets.compare_digest(x_api_key.encode(), config.API_KEY.encode()):
        raise HTTPException(401, "Bad API key")
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(400, "Body must be JSON")
    items = body if isinstance(body, list) else [body]
    if len(items) > 500 or not all(isinstance(i, dict) for i in items):
        raise HTTPException(400, "Send one object or a list of up to 500 objects")
    alerts = 0
    for item in items:
        alerts += len(await pipeline.handle(parsers.parse_windows(item)))
    return {"accepted": len(items), "alerts": alerts}


@app.get("/api/events")
async def list_events(limit: int = 100):
    return db.events(max(1, min(limit, 1000)))


@app.get("/api/alerts")
async def list_alerts(limit: int = 100, after_id: int = 0):
    return db.alerts(max(1, min(limit, 1000)), after_id)


@app.post("/api/ingest/syslog")
async def receive_syslog(request: Request, x_api_key: str = Header(default="")):
    """Plain-text syslog lines (one per line), handy for quick tests with curl."""
    if not secrets.compare_digest(x_api_key.encode(), config.API_KEY.encode()):
        raise HTTPException(401, "Bad API key")
    lines = (await request.body()).decode("utf-8", "replace").splitlines()[:500]
    alerts = 0
    for line in lines:
        if line.strip():
            for event in parsers.parse_syslog(line, "api"):
                alerts += len(await pipeline.handle(event))
    return {"accepted": len(lines), "alerts": alerts}


@app.get("/api/charts")
async def charts():
    s = db.stats()
    return {"per_minute": s["per_minute"], "by_severity": s["by_severity"]}


@app.get("/api/stats")
async def stats():
    return db.stats()


@app.websocket("/ws")
async def live(ws: WebSocket):
    await ws.accept()
    clients.add(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        clients.discard(ws)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=config.WEB_HOST, port=config.WEB_PORT)
