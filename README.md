# NIDS Log Analyzer MVP

A local, defensive log-analysis prototype for CICIDS2017-style CSV flow records.

## What works in this MVP

- Upload one CSV from the React interface.
- Parse and validate the CSV in FastAPI.
- Recognize common CICIDS2017 label spellings, including the Web Attack labels with damaged character encoding.
- Summarize benign/suspicious flow counts and attack-class distribution.
- Group suspicious records by source IP when the uploaded CSV actually contains a source-IP column.
- Generate transparent, heuristic source-IP risk-prioritization scores and evidence.
- Export the report as JSON and the source-IP findings as CSV.
- Run the extracted `StandardScaler -> IncrementalPCA -> RandomForest rf2` artifacts when they are present in `backend/models/`.

## Important limits (read before interpreting results)

1. The supplied notebook does **not** save a model artifact. Therefore, a fresh checkout starts with ML inference disabled. Until you export the notebook objects, the app uses the CSV's `Label` column as CICIDS2017 **benchmark ground truth**, not as an ML prediction. The UI explicitly identifies this mode.
2. The notebook uses the scaler and IncrementalPCA fitted before the train/test split and applies SMOTE before the split. Exporting it preserves the user's existing model for this MVP, but its reported evaluation may be optimistic. Do not describe it as production-validated.
3. The notebook's multiclass model only includes classes retained by its `>1950` sample threshold. Rare labels excluded from training cannot be predicted by that model.
4. The common CICIDS2017 MachineLearningCVE files contain 78 flow features and a `Label` column, but often do **not** contain source/destination IP addresses. If your uploaded CSV has no source-IP field, this app cannot recover an attacker IP from the flow features. It will show no IP attribution rather than invent one. Use a CICIDS2017 export that preserves `Source IP`/`Destination IP`, or later correlate flow records with PCAP/sensor metadata.
5. A source IP is an observed network address, not proof of the attacker's identity. Risk scores are heuristic prioritization values, not calibrated compromise probabilities.
6. This MVP accepts CSV only, with a 100 MB upload limit and 300,000 rows per upload. For large CICIDS2017 files, split them into smaller CSVs.

## Requirements

- Python 3.10+
- Node.js 18+
- 2 terminals

## Deployed endpoints

- Frontend: <https://frontend-ivory-seven-50.vercel.app/>
- Backend API: <https://nids-1-1.onrender.com>
- Backend health check: <https://nids-1-1.onrender.com/api/health>

The frontend defaults to this backend URL. Set `VITE_API_BASE_URL` in Vercel only when overriding it. The backend allows this Vercel origin for browser API requests. The Windows sensor's `config.json` also points to the deployed backend; add its one-time sensor key after registering a device.

## 1. Start the backend

From the project root:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Backend health check: <http://127.0.0.1:8000/api/health>
API docs: <http://127.0.0.1:8000/docs>

## 2. Start the frontend

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173>.

## 3. First test

Use the included sample:

`frontend/public/sample_cicids_mini.csv`

In the browser, select the sample CSV and click **Analyze file**. The report should show benchmark labels, 8 flows, suspicious source-IP groups, attack distribution and evidence. These are sample labels, not model predictions.

## 4. Load the extracted Random Forest model

The project includes the five artifacts exported from the trained notebook:

- `backend/models/random_forest.pkl` — Random Forest Model 2 (`rf2`)
- `backend/models/scaler.pkl` — fitted `StandardScaler`
- `backend/models/pca.pkl` — fitted `IncrementalPCA`
- `backend/models/preprocessing.pkl` — original feature order, dropped columns and saved imputation values
- `backend/models/metadata.json` — model configuration and class metadata

The FastAPI model adapter loads these files directly. It checks that the scaler expects 70 features, PCA projects them to 35 components, and the Random Forest accepts those 35 components. No notebook re-export or model retraining is required.

The artifacts were serialized with scikit-learn 1.6.1, so the backend requirements pin that version to avoid pickle compatibility problems. Only load these joblib files from a trusted source.

After starting the backend, open <http://127.0.0.1:8000/api/health>. The `ml_model.ready` field should be `true`, and the response should list seven classes. Upload a complete CICIDS2017 flow CSV with the same 70 model feature columns to run ML inference. The small bundled sample CSV intentionally contains only a subset of features, so it will show benchmark-label mode rather than ML predictions.

The model's training pipeline fitted StandardScaler and IncrementalPCA before the train/test split and applied SMOTE before the split. This integration preserves the supplied trained model; it does not make the model production-validated.

## 5. API

- `GET /api/health` — API and model status.
- `POST /api/analyze` — multipart upload with form field `file` (CSV).

## Project structure

```text
backend/
  app/main.py                 FastAPI application and upload endpoint
  app/services/model_service.py  Notebook model adapter
  app/services/analysis_service.py  CICIDS parsing, summaries, IP grouping and risk evidence
  models/                     Extracted RF, scaler, PCA and metadata artifacts
  tools/                      Notebook export helper
frontend/
  src/App.jsx                 Upload interface and report dashboard
  src/styles.css              Responsive dark SOC styling
  public/sample_cicids_mini.csv  Small test file
```

## Next development steps

1. Rebuild the model evaluation without leakage and package a corrected pipeline.
2. Add chunked processing and persisted report history for larger datasets.
3. Add PCAP ingestion using Zeek/Argus/CICFlowMeter-compatible flow extraction.
4. Add Linux auth.log and web-server log parsers as separate event types; do not feed those logs directly into the CICIDS flow model.
5. Correlate network-flow events with server-agent events in a central event schema.

## 6. Distributed website sensors (new MVP layer)

The project now supports authenticated server-side sensors in addition to CSV uploads:

- `POST /api/sensors/register` — provision a sensor (requires `X-Admin-Key`).
- `POST /api/sensors/heartbeat` — sensor liveness (requires `X-Sensor-Key`).
- `POST /api/sensors/flows` — submit up to 500 CICIDS-compatible flows for immediate RF inference.
- `GET /api/sensors` — registered sensors, aggregate counters and latest detections.
- `WS /api/ws` — live notification channel for dashboard refreshes.

Sensor records and detections are stored in `backend/data/nids.sqlite3`. Sensor API keys are returned once at registration; only their SHA-256 hashes are stored. Set a strong admin key before running beyond a local lab:

```bash
export NIDS_ADMIN_API_KEY='replace-with-a-long-random-secret'
```

Open **Connected Sensors** in the dashboard. Enter that admin key and a website/tenant name to register a sensor. Copy the generated sensor key immediately; it is not shown again. Keep it on the monitored server, never in browser JavaScript or a public repository.

### Flow source and sensor agent

The included `sensor-agent/` forwards completed CICFlowMeter-compatible CSV flow records to the central API. It does **not** pretend to reconstruct all 70 CICIDS features from ordinary web requests. Install/configure CICFlowMeter on a Linux host you own or are authorized to monitor, and write its output as `/data/flows.csv` in the agent's mounted data directory. Then:

```bash
cd sensor-agent
cp .env.example .env
# Edit .env: set NIDS_API_URL and NIDS_SENSOR_KEY
mkdir -p data
# Place/rotate a completed CICFlowMeter CSV at data/flows.csv
docker compose up --build -d
```

The agent forwards batches and archives the source CSV after successful delivery. Use a fresh `flows.csv` for each completed capture window. The central API rejects records missing any of the model's saved 70 feature columns. CICFlowMeter's output must retain the same feature names; extra metadata columns such as Source IP, Destination IP, ports, Protocol and Timestamp are retained for the dashboard.

### Important deployment boundaries

- A browser JavaScript snippet cannot sniff server-side packets. Install the sensor on the website's server, network gateway, or authorized reverse-proxy host.
- HTTPS payload contents are not visible to a passive network sensor. This design uses flow metadata/features; it does not decrypt visitor sessions.
- The MVP database is SQLite and intended for a single-node prototype. Use PostgreSQL, tenant authorization, TLS termination, rate limits, secret rotation and audit logging before a multi-customer deployment.
- Configure `NIDS_ADMIN_API_KEY` and serve the API over HTTPS before exposing it to the internet. The default development admin key is intentionally local-development-only.
- The supplied model has seven trained classes. It cannot identify attack classes excluded during training and is not an open-set detector or an automated blocking system.
# NIDS-1.1
