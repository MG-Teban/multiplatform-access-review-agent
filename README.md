# MultiPlatform Access Review Agent

> Enterprise Identity Governance Engine — automated access review across Azure, AWS and Google Workspace with risk scoring, audit-ready reports and SIEM integration.

---

## Overview

This platform automates the **Access Review** process across multiple cloud identity providers. It collects user access data, compares it against a least-privilege baseline, detects anomalies, calculates a risk score per user, and generates audit-ready reports.

Built for enterprise environments targeting **ISO 27001**, **SOC 2**, and **Australian Privacy Principles (APP)** compliance.

---

## Pipeline

```
Collectors → Normalizer → Analyzer → Risk Engine → Report Engine → Output
```

| Stage | Responsibility |
|---|---|
| **Collectors** | Fetch raw user data from Azure, AWS, Google (with retry + timeout) |
| **Normalizer** | Convert provider-specific data into a unified `NormalizedUser` schema |
| **Analyzer** | Baseline comparison + anomaly detection (inactivity, no MFA, disabled with perms) |
| **Risk Engine** | Score each user 0–100, classify LOW / MEDIUM / HIGH |
| **Report Engine** | Generate JSON (audit-ready) + CSV (for compliance teams) |

---

## Risk Scoring

| Score | Level | Typical triggers |
|---|:---:|---|
| 60 – 100 | **HIGH** | Admin without MFA, disabled account with active roles |
| 30 – 59 | **MEDIUM** | Inactive > 90 days, permissions above baseline |
| 0 – 29 | **LOW** | Active user, MFA enabled, within baseline |

### Scoring Rules

```
Admin role (no MFA)              → +40 pts × 1.3 (admin multiplier)
Disabled + admin roles           → +35 pts × 1.2 (disabled multiplier)
Inactive > 180 days              → +30 pts
No MFA (non-admin)               → +25 pts
Account never logged in          → +25 pts
Excessive permissions            → +20 pts
Baseline violation               → +15–30 pts
─────────────────────────────────────────────
Cap: 100
```

---

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                POST /review/run                          │
│         {"providers": ["azure","aws","google"]}          │
└─────────────────────┬────────────────────────────────────┘
                      │
          ┌───────────┼───────────┐
          ▼           ▼           ▼
    AzureCollector  AWSCollector  GoogleCollector
    (Graph API)     (boto3 IAM)   (Admin SDK)
          │           │           │
          └───────────┼───────────┘
                      ▼
               Normalizer Layer
          (unified NormalizedUser)
                      │
          ┌───────────┴────────────┐
          ▼                        ▼
   BaselineComparator       AnomalyDetector
   (perms vs baseline)      (inactivity, MFA, disabled)
          │                        │
          └───────────┬────────────┘
                      ▼
                 Risk Engine
             (score + level + recs)
                      │
              Report Engine
           ┌──────────┴──────────┐
           ▼                     ▼
       JSON Report           CSV Report
      (audit-ready)       (compliance team)
           │
    ┌──────┴──────┐
    ▼             ▼
  Splunk      ServiceNow
  (HIGH risk  (tickets for
   events)     HIGH users)
```

---

## API Reference

### `POST /review/run`
Run a full access review across the specified providers.

```bash
curl -X POST http://localhost:8000/review/run \
  -H "Content-Type: application/json" \
  -d '{
    "providers": ["azure", "aws", "google"],
    "use_mock": true
  }'
```

**Response:**
```json
{
  "report_id": "f3a2b1c4-...",
  "status": "completed",
  "message": "Analysis completed. 4 HIGH risk users detected.",
  "providers_scanned": ["azure", "aws", "google"],
  "total_users_analyzed": 13,
  "high_risk_users": 4,
  "duration_seconds": 1.24
}
```

### `GET /report/{report_id}`
Retrieve a previously generated report.

```bash
curl http://localhost:8000/report/f3a2b1c4-...
```

**Response includes:**
- Executive summary (risk distribution, top issues, stats)
- Full user list sorted by risk level
- Per-user: findings, risk score, recommendations
- Compliance tags per finding (ISO 27001, SOC 2, APP)

### `GET /health`
```bash
curl http://localhost:8000/health
```

---

## Getting Started

### Local setup

```bash
# 1. Clone
git clone https://github.com/MG-Teban/multiplatform-access-review-agent.git
cd multiplatform-access-review-agent

# 2. Virtual environment
python -m venv .venv && source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure
cp .env.example .env
# Set JWT_SECRET_KEY — leave USE_MOCK=true to start with sample data

# 5. Run
uvicorn main:app --reload
# Docs: http://localhost:8000/docs
```

### Run with mock data (no cloud credentials needed)

```bash
curl -X POST http://localhost:8000/review/run \
  -H "Content-Type: application/json" \
  -d '{"providers": ["azure", "aws", "google"], "use_mock": true}'
```

The mock dataset includes 13 users covering all risk profiles:
- Normal active user with MFA → **LOW**
- Admin without MFA → **HIGH**
- Inactive > 90 days → **HIGH**
- Disabled account with admin roles → **HIGH**
- Service account (CI/CD) → **LOW**

### Docker

```bash
docker-compose up --build
```

### Run tests

```bash
pytest -v
```

---

## Project Structure

```
├── app/
│   ├── api/routes/           # FastAPI endpoints
│   ├── collectors/           # Azure, AWS, Google + Mock
│   ├── normalizers/          # Per-provider normalizers + pipeline
│   ├── analyzers/            # Baseline comparator + anomaly detector
│   ├── risk/                 # Scoring engine + configurable rules
│   ├── reports/              # JSON + CSV generators
│   ├── integrations/         # Splunk, ServiceNow
│   ├── models/               # NormalizedUser, UserRiskResult, ReviewReport
│   └── utils/                # Config, structured logging, retry
├── tests/
├── main.py
├── Dockerfile
└── .env.example
```

---

## Cloud Provider Setup

### Azure Entra ID
1. Register an app in [Azure Portal → App registrations](https://entra.microsoft.com)
2. API permissions (application): `User.Read.All`, `Directory.Read.All`, `AuditLog.Read.All`
3. Set `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`

### AWS IAM
1. Create IAM user with read-only permissions: `IAMReadOnlyAccess`, `AmazonCognitoReadOnly`
2. Set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
3. Production: use IAM Roles with STS instead of static keys

### Google Workspace
1. Create Service Account with Domain-Wide Delegation
2. OAuth scope: `https://www.googleapis.com/auth/admin.directory.user.readonly`
3. Set `GOOGLE_SERVICE_ACCOUNT_FILE`, `GOOGLE_ADMIN_EMAIL`

---

## Compliance Coverage

| Framework | Controls |
|---|---|
| ISO 27001 | A.9.2 (User access management), A.9.4 (Access control), A.12.4 (Logging) |
| SOC 2 | CC6.1 (Logical access), CC6.3 (Access removal), CC7.2 (Monitoring) |
| Australian Privacy Principles | APP 11 (Security of personal information) |

---

## Tech Stack

| Layer | Technology |
|---|---|
| API | FastAPI + Pydantic v2 |
| Azure | Microsoft Graph API (httpx) |
| AWS | boto3 IAM |
| Google | google-api-python-client (Admin SDK) |
| Async | asyncio + httpx |
| Logging | python-json-logger (structured JSON) |
| Testing | pytest + pytest-asyncio |
| Container | Docker + docker-compose |

---

*Part of the IAM Engineering portfolio — built for Cloud Security roles in enterprise environments.*
