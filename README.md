# NexusGuard MVP

Real-time interbank mule-network contagion defense platform (**0% PII** across bank boundaries) combining a **64-Byte Cryptographic Risk Token**, **Decree 52 Art. 11 Tagged-Tranche Watermark** accounting, **120ms Fail-Open Circuit Breaker**, **Ed25519 JWS ISO 20022 Trace Certificates**, and **CPU-quantized INT8 ONNX** risk inference with live SHAP explanations.

## Repository Structure

```text
NexusGuard/
├── backend/                  # FastAPI + AI/ML (INT8 ONNX) + Crypto (Python)
│   ├── app/
│   │   ├── main.py           # FastAPI routes, CORS, WebSocket hub
│   │   ├── config.py         # Regulatory & SLA thresholds (0.85, 120ms, 15m, QĐ 2345)
│   │   ├── schemas.py        # Pydantic v2 Shared API Contract v1
│   │   ├── crypto/           # 64B Token codec, VOPRF pseudonymizer, Ed25519 JWS cert
│   │   ├── core/             # 3-Bank Digital Twin ledger, Watermark, 120ms Fail-Open relay
│   │   ├── ai/               # VN synthetic generator, FedAvg->INT8 ONNX, live ONNX SHAP
│   │   └── demo/             # 1-click scenarios (Multi-Hop Scam, SME Unlock, WAN Fail-Open)
│   ├── models/               # Exported INT8 ONNX model, scaler metadata & ablation metrics
│   └── tests/                # Unit, crypto, watermark, AI & E2E API/WS tests
└── frontend/                 # React + TypeScript + Vite (Frontend Lead workspace)
```

## Backend Quickstart

```bash
cd backend
uv venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

uv pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

- Health check: `GET http://localhost:8000/api/v1/health`
- Interactive OpenAPI docs: `http://localhost:8000/docs`
- WebSocket live stream: `ws://localhost:8000/ws/live-events`

## Running in Production Mode (Single-Origin)

Build the React frontend once, then serve the entire full-stack app (SPA + REST API + WebSocket) from one FastAPI process at `http://localhost:8000`:

```bash
cd frontend
npm ci
npm run build

cd ../backend
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Running in Development Mode (Hot Reload)

Terminal 1 (Backend on `:8000`):
```bash
cd backend
uvicorn app.main:app --reload --port 8000
```

Terminal 2 (Frontend on `:5173`, proxying `/api` and `/ws` to `:8000`):
```bash
cd frontend
npm install
npm run dev
```

## Running Tests & Linting

```bash
cd backend
pytest -v
ruff check app tests
```

## Retraining the INT8 ONNX Model & 3-Way Ablation

```bash
cd backend
uv pip install -r requirements-train.txt
python -m app.ai.train_export_onnx
```
