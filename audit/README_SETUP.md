# CloudGuardAI2 — Complete Setup, Installation & Operation Guide (Deliverable E)

This guide provides end-to-end instructions for installing, configuring, running, testing, and safely shutting down **CloudGuardAI2** on Windows and Linux platforms.

---

## 1. System Requirements & Prerequisites

### Hardware Requirements
- **CPU:** Dual-core 2.0 GHz or higher (Quad-core recommended for background scan workers)
- **RAM:** Minimum 4 GB (8 GB recommended)
- **Disk Space:** 2 GB free disk space

### Software Runtimes
- **Python:** Python 3.10 to 3.14 (Tested on Python 3.14.6 in virtual environment)
- **Node.js:** Node.js 18.x or 20.x+ (Tested on Node.js v24.18.0)
- **Package Manager:** npm 9.x+ (Tested on npm 11.16.0)
- **Database:** MongoDB Atlas (Cloud) or local MongoDB Community Server 6.0+
- **Optional:** Redis (for distributed rate limiting; falls back to in-memory if omitted)
- **Containerization:** Docker & Docker Compose (Optional for container deployment)

---

## 2. Environment Configuration

### Step 1: Create Environment Files
Copy the provided `.env.example` templates to active `.env` files.

#### Windows (PowerShell)
```powershell
# From workspace root: d:\CloudGuardAI2
Copy-Item .env.example .env
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env
```

#### Linux / macOS (Bash)
```bash
# From workspace root
cp .env.example .env
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

### Step 2: Configure Environment Variables in `backend/.env`
Edit `backend/.env` with your values:
```env
# MongoDB Connection String (Atlas SRV or Local)
MONGODB_URL=mongodb+srv://<username>:<password>@cluster0.mongodb.net/?retryWrites=true&w=majority
DATABASE_NAME=cloudguardai

# JWT Signing Secret (Generate with: openssl rand -hex 32)
SECRET_KEY=9a4f2c8d1e3b5a7f6c9d0e2b4a6c8e0f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=1440

# Google Gemini AI Integration (Free API key from https://aistudio.google.com/)
GEMINI_API_KEY=your_actual_gemini_api_key_here
GEMINI_MODEL=gemini-3.8-flash
GEMINI_TIMEOUT_SECONDS=30

# Application Environment
APP_ENV=development
FRONTEND_URL=http://localhost:5173,http://localhost:5174

# Background Worker Settings
ENABLE_INPROCESS_SCAN_WORKER=true
```

### Step 3: Configure `frontend/.env`
```env
VITE_API_URL=http://localhost:8000
```

---

## 3. Installation & Dependency Setup

### 3.1 Backend Setup (Python)

#### Windows (PowerShell)
```powershell
cd d:\CloudGuardAI2\backend

# Create virtual environment (if not already created)
python -m venv venv

# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Upgrade pip and install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

#### Linux (Bash)
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3.2 Frontend Setup (React + Vite)

#### Windows / Linux
```bash
cd frontend
npm install
```

---

## 4. Running CloudGuardAI2 Locally

To run the complete platform locally, open two terminal windows (one for Backend, one for Frontend).

### Terminal 1: Start Backend (FastAPI API Gateway)
```powershell
cd d:\CloudGuardAI2\backend
.\venv\Scripts\Activate.ps1
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
- **REST API Base:** `http://127.0.0.1:8000`
- **Interactive Swagger Documentation:** `http://127.0.0.1:8000/docs`
- **Liveness Health Probe:** `http://127.0.0.1:8000/health`
- **Readiness DB Probe:** `http://127.0.0.1:8000/health/ready`

> **Note on Scan Worker:**  
> When `ENABLE_INPROCESS_SCAN_WORKER=true` (the default in `backend/.env`), the scan worker automatically runs inside an asynchronous background thread.  
> In high-throughput production environments, set `ENABLE_INPROCESS_SCAN_WORKER=false` and run the dedicated standalone worker in a separate terminal:
> ```powershell
> python worker.py
> ```

### Terminal 2: Start Frontend (React 19 + Vite)
```powershell
cd d:\CloudGuardAI2\frontend
npm run dev
```
- **Web Application UI:** `http://localhost:5173` (or `http://localhost:5174` if 5173 is in use)

---

## 5. Running via Docker & Docker Compose

For a complete containerized environment with isolated networking and production Nginx web server:

```powershell
cd d:\CloudGuardAI2

# Build and start backend, worker, and frontend containers
docker compose up --build -d

# Verify container health
docker compose ps
```
- **Frontend Container:** `http://localhost:3000`
- **Backend Container:** `http://localhost:8000`
- **View Container Logs:**
  ```powershell
  docker compose logs -f backend
  ```

---

## 6. Running the Automated Test Suite

### 6.1 Backend Pytest Suite (753 Tests)
```powershell
cd d:\CloudGuardAI2\backend
.\venv\Scripts\Activate.ps1

# Run the complete test suite
pytest -q

# Run specific functional suites
pytest test_health_endpoints.py
pytest test_phase1_posture_risk_semantics.py
pytest test_phase2_drift_detection.py
pytest test_phase3_safe_remediation_rollback.py
pytest test_phase4_ai_security_reliability.py
pytest test_phase5_attack_path_analysis.py
```

### 6.2 Frontend Tests & Production Build (38 Tests)
```powershell
cd d:\CloudGuardAI2\frontend

# Run frontend unit & E2E tests
npm test

# Run ESLint validation
npm run lint

# Validate production bundle build
npm run build
```

---

## 7. Safe Shutdown Procedure

### Stopping Local Processes
1. **Frontend:** In the Vite terminal, press `Ctrl + C` and type `y` to terminate the development server.
2. **Backend:** In the Uvicorn terminal, press `Ctrl + C`. FastAPI's lifespan context manager will cleanly stop background threads, flush structured logs, and close database connection pools.
3. **Deactivate Virtualenv:**
   ```powershell
   deactivate
   ```

### Stopping Docker Containers
```powershell
cd d:\CloudGuardAI2
docker compose down
```
To also remove volumes:
```powershell
docker compose down -v
```

---

## 8. Troubleshooting & FAQ

| Symptom | Likely Cause | Safe Resolution |
|---|---|---|
| `MONGODB_URL is not configured` | Missing `.env` in `backend/` | Copy `backend/.env.example` to `backend/.env` and supply valid MongoDB Atlas URI. |
| `503 Service dependencies unavailable` on `/health/ready` | MongoDB Atlas cluster paused, network blocked, or invalid credentials | Verify internet connection and whitelist your current IP address in MongoDB Atlas Network Access. |
| `401 Unauthorized` on API calls | JWT token expired or missing | Re-login via `/auth/login` to obtain fresh JWT token. |
| Port 8000 already in use | Another Uvicorn process is running | Check active tasks: `netstat -ano \| findstr :8000` and stop the stale PID. |
| Vite dev server opens on port 5174 | Port 5173 is occupied | CloudGuardAI's CORS is pre-configured to accept both `5173` and `5174`. Both ports work seamlessly. |
