from __future__ import annotations

from io import BytesIO
import logging
from typing import Any

import pandas as pd
from fastapi import FastAPI, File, Header, HTTPException, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .config import ALLOWED_ORIGINS, MAX_ROWS, MAX_UPLOAD_BYTES, MODEL_DIR, DATABASE_PATH, ADMIN_API_KEY
from .services.analysis_service import analyze_frame
from .services.model_service import CICIDSModel
from .services.sensor_service import SensorStore
from .services.live_hub import hub

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("nids-analyzer")

app = FastAPI(title="NIDS Lab API", version="0.2.0", description="CICIDS2017 analysis and authenticated network sensor ingestion.")
app.add_middleware(CORSMiddleware, allow_origins=ALLOWED_ORIGINS, allow_credentials=False,
                   allow_methods=["GET", "POST", "PATCH", "DELETE"],
                   allow_headers=["Content-Type", "X-Sensor-Key", "X-Admin-Key"])
model = CICIDSModel(MODEL_DIR)
sensor_store = SensorStore(DATABASE_PATH)


class RegisterSensor(BaseModel):
    site_name: str = Field(min_length=2, max_length=120)
    hostname: str | None = Field(default=None, max_length=255)


class Heartbeat(BaseModel):
    hostname: str | None = Field(default=None, max_length=255)
    operating_system: str | None = Field(default=None, pattern=r"^(Windows|Linux|macOS|Other)$")
    local_ips: list[str] | None = Field(default=None, max_length=64)
    interfaces: list[dict[str, Any]] | None = Field(default=None, max_length=64)


class DeviceCreate(BaseModel):
    device_name: str = Field(min_length=1, max_length=120)
    ip_address: str = Field(min_length=3, max_length=45)
    hostname: str | None = Field(default=None, max_length=255)
    operating_system: str = Field(pattern=r"^(Windows|Linux|macOS|Other)$")
    description: str | None = Field(default=None, max_length=500)


class DeviceUpdate(BaseModel):
    device_name: str | None = Field(default=None, min_length=1, max_length=120)
    ip_address: str | None = Field(default=None, min_length=3, max_length=45)
    hostname: str | None = Field(default=None, max_length=255)
    operating_system: str | None = Field(default=None, pattern=r"^(Windows|Linux|macOS|Other)$")
    description: str | None = Field(default=None, max_length=500)


class FlowBatch(BaseModel):
    flows: list[dict[str, Any]] = Field(min_length=1, max_length=500)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "NIDS Lab", "ml_model": model.info,
            "upload_limits": {"max_bytes": MAX_UPLOAD_BYTES, "max_rows": MAX_ROWS},
            "sensor_ingestion": True}


@app.post("/api/analyze")
async def analyze(file: UploadFile = File(...)):
    filename = (file.filename or "upload.csv").replace("\\", "/").split("/")[-1]
    if not filename.lower().endswith(".csv"):
        raise HTTPException(status_code=415, detail="MVP accepts CSV files only. Upload a CICIDS2017 CSV.")
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if not content:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 100 MB MVP upload limit.")
    try:
        frame = pd.read_csv(BytesIO(content), low_memory=False, nrows=MAX_ROWS + 1, encoding_errors="replace")
    except Exception as exc:
        logger.exception("CSV parsing failed")
        raise HTTPException(status_code=400, detail=f"Could not parse CSV: {exc}") from exc
    if len(frame) > MAX_ROWS:
        raise HTTPException(status_code=413, detail=f"This MVP accepts up to {MAX_ROWS:,} rows per upload.")
    if frame.empty:
        raise HTTPException(status_code=400, detail="The CSV contains headers but no data rows.")
    try:
        return analyze_frame(frame, model, filename)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Analysis failed")
        raise HTTPException(status_code=500, detail="Analysis failed. Check the backend terminal for details.") from exc


def require_sensor(api_key: str | None):
    if not api_key:
        raise HTTPException(status_code=401, detail="Missing X-Sensor-Key header.")
    sensor = sensor_store.authenticate(api_key)
    if not sensor:
        raise HTTPException(status_code=401, detail="Invalid sensor key.")
    return sensor


@app.post("/api/sensors/register")
def register_sensor(payload: RegisterSensor, x_admin_key: str | None = Header(default=None)):
    if not x_admin_key or x_admin_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Valid X-Admin-Key required to register a sensor.")
    return sensor_store.register(payload.site_name.strip(), payload.hostname)


def require_admin(admin_key: str | None):
    if not admin_key or admin_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Valid X-Admin-Key required.")


@app.get("/api/devices")
def get_devices():
    return sensor_store.get_devices()


@app.post("/api/devices")
def create_device(payload: DeviceCreate, x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    if not payload.device_name.strip():
        raise HTTPException(status_code=422, detail="Device name cannot be empty.")
    try:
        result = sensor_store.create_device(
            payload.device_name.strip(),
            payload.ip_address.strip(),
            payload.hostname.strip() if payload.hostname else None,
            payload.operating_system,
            payload.description.strip() if payload.description else None,
        )
    except ValueError as exc:
        status = 409 if 'already exists' in str(exc) else 422
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    return result


@app.get("/api/devices/{device_id}")
def get_device(device_id: str):
    device = sensor_store.get_device(device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    return device


@app.patch("/api/devices/{device_id}")
def update_device(
    device_id: str,
    payload: DeviceUpdate,
    x_admin_key: str | None = Header(default=None),
):
    require_admin(x_admin_key)
    updates = payload.model_dump(exclude_unset=True)
    if 'ip_address' in updates and updates['ip_address'] is None:
        raise HTTPException(status_code=422, detail="IP address cannot be empty.")
    if 'operating_system' in updates and updates['operating_system'] is None:
        raise HTTPException(status_code=422, detail="Operating system cannot be empty.")
    for field in ('device_name', 'hostname', 'description'):
        if field in updates and updates[field] is not None:
            updates[field] = updates[field].strip() or None
    if updates.get('device_name') is None and 'device_name' in updates:
        raise HTTPException(status_code=422, detail="Device name cannot be empty.")
    try:
        device = sensor_store.update_device(device_id, updates)
    except ValueError as exc:
        status = 409 if 'already exists' in str(exc) else 422
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    return device


@app.delete("/api/devices/{device_id}", status_code=204)
def remove_device(device_id: str, x_admin_key: str | None = Header(default=None)):
    require_admin(x_admin_key)
    if not sensor_store.delete_device(device_id):
        raise HTTPException(status_code=404, detail="Device not found.")


@app.get("/api/sensors")
def get_sensors():
    return sensor_store.dashboard()


@app.post("/api/sensors/heartbeat")
async def sensor_heartbeat(payload: Heartbeat, x_sensor_key: str | None = Header(default=None)):
    sensor = require_sensor(x_sensor_key)
    last_seen = sensor_store.heartbeat(
        sensor["sensor_id"],
        payload.hostname,
        payload.operating_system,
        payload.local_ips,
        payload.interfaces,
    )
    await hub.broadcast({"type": "sensor_heartbeat", "sensor_id": sensor["sensor_id"], "last_seen": last_seen})
    return {"ok": True, "sensor_id": sensor["sensor_id"], "last_seen": last_seen}


@app.post("/api/sensors/flows")
async def ingest_flows(payload: FlowBatch, x_sensor_key: str | None = Header(default=None)):
    sensor = require_sensor(x_sensor_key)
    if not model.ready:
        raise HTTPException(status_code=503, detail="The CICIDS2017 ML model is not loaded; flow inference is unavailable.")
    feature_columns = list(model.preprocessing.get("original_features") or model.metadata.get("original_features", []))
    normalized_rows = []
    for index, row in enumerate(payload.flows):
        normalized = {str(k).strip(): v for k, v in row.items()}
        missing = [column for column in feature_columns if column not in normalized]
        if missing:
            raise HTTPException(status_code=422, detail=f"Flow {index} is missing model features: {missing[:8]}")
        normalized_rows.append(normalized)
    try:
        frame = pd.DataFrame(normalized_rows)
        predictions, confidences = model.predict(frame)
        events = sensor_store.save_events(sensor, normalized_rows, predictions, confidences)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Sensor flow inference failed")
        raise HTTPException(status_code=500, detail="Flow inference failed.") from exc
    result = {"accepted": len(events), "events": events}
    await hub.broadcast({"type": "flow_batch", **result})
    return result


@app.websocket("/api/ws")
async def live_updates(websocket: WebSocket):
    await hub.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(websocket)
