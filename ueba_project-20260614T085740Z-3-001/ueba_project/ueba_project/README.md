# UEBA Insider Threat Detection System — Backend
**CSEC4200 Graduation Project | Birzeit University**
**Team:** Zaid Jarabah, Osama Shalabi, Bara'a Sabbah

---

## Quick Start

```bash
# 1. Install dependencies
pip install django djangorestframework scikit-learn pandas numpy joblib

# 2. Apply migrations
python manage.py migrate

# 3. Seed initial data (users + MITRE ATT&CK)
python manage.py setup_ueba

# 4. Start the server
python manage.py runserver
```

**Default users:**
| Username | Password     | Role    |
|----------|-------------|---------|
| admin    | Admin@1234  | Admin   |
| analyst  | Analyst@1234 | Analyst |

---

## Project Structure

```
ueba_project/
├── accounts/          # Auth, RBAC, Audit Logs
├── logs/              # Log upload, preprocessing, normalization
├── detection/         # Feature extraction, ML detection, risk aggregation
├── alerts/            # Alert generation, MITRE mapping, explainability
├── core/              # Health, stats, config
├── storage/
│   ├── raw_logs/      # Uploaded CSV files
│   ├── processed/     # Normalized data exports
│   ├── alert_exports/ # CSV/JSON alert exports
│   └── models/        # Joblib ML model artifacts
└── ueba_database.sqlite3
```

---

## Full API Reference

### Authentication
| Method | Endpoint              | Description                  | Auth Required |
|--------|-----------------------|------------------------------|---------------|
| POST   | /api/auth/login/      | Login → returns token        | No            |
| POST   | /api/auth/logout/     | Logout, invalidate token     | Yes           |
| GET    | /api/auth/me/         | Current user profile         | Yes           |
| GET    | /api/auth/users/      | List all users (admin only)  | Admin         |
| POST   | /api/auth/users/      | Create user (admin only)     | Admin         |
| GET    | /api/auth/audit-logs/ | System audit trail           | Admin         |

### Log Ingestion
| Method | Endpoint                  | Description                     |
|--------|---------------------------|---------------------------------|
| POST   | /api/logs/upload/         | Upload CSV log file             |
| GET    | /api/logs/                | List uploaded files             |
| GET    | /api/logs/<id>/           | File details                    |
| DELETE | /api/logs/<id>/           | Delete log file                 |
| GET    | /api/logs/normalized/     | Browse normalized records       |

### Detection Pipeline
| Method | Endpoint                  | Description                          |
|--------|---------------------------|--------------------------------------|
| POST   | /api/detection/run/       | Run full detection pipeline          |
| GET    | /api/detection/profiles/  | Browse daily behavioral profiles     |
| GET    | /api/detection/outputs/   | Browse anomaly detection outputs     |
| GET    | /api/detection/risk/      | Browse risk aggregation results      |
| GET    | /api/detection/models/    | Active ML model artifacts            |

### Alerts & Investigation
| Method | Endpoint                  | Description                            |
|--------|---------------------------|----------------------------------------|
| GET    | /api/alerts/              | Alert list (filterable)                |
| GET    | /api/alerts/<id>/         | Full alert detail + MITRE + explanation|
| PATCH  | /api/alerts/<id>/         | Update alert status / analyst notes   |
| GET    | /api/alerts/summary/      | Dashboard summary statistics          |
| GET    | /api/alerts/export/       | Export alerts as CSV or JSON          |
| GET    | /api/alerts/mitre/        | ATT&CK technique knowledge base       |
| POST   | /api/alerts/mitre/seed/   | Re-seed ATT&CK database               |

### System
| Method | Endpoint      | Description                     |
|--------|---------------|---------------------------------|
| GET    | /api/health/  | Health check (public)           |
| GET    | /api/stats/   | System-wide statistics          |
| GET    | /api/config/  | View UEBA configuration (admin) |
| PATCH  | /api/config/  | Update thresholds (admin)       |

---

## CSV Log Format

Upload CSV files matching these schemas (CERT Insider Threat Dataset compatible):

**Logon** (`source_type=logon`):
```
user, date, activity, pc, [ip]
```

**File** (`source_type=file`):
```
user, date, filename, activity, [size], [pc]
```

**Email** (`source_type=email`):
```
user, date, to, activity, [subject], [size]
```

**Web** (`source_type=web`):
```
user, date, url, activity
```

**Device** (`source_type=device`):
```
user, date, activity, [device_id]
```

---

## Detection Pipeline Flow

```
CSV Upload → Validate → Normalize → DailyProfile (features)
           → IsolationForest → DetectionOutput (anomaly score)
           → RiskAggregation (7-day window) → AlertRecord
           → ExplainabilityService → MITRE ATT&CK Mapping
           → SIEM Forwarding (if score ≥ 85)
```

## Extracted Features (18 per user/day)
`total_events`, `logon_count`, `failed_logon_count`, `unique_pcs`,
`after_hours_logons`, `weekend_logons`, `file_access_count`, `unique_files`,
`removable_media_activity`, `large_file_transfers`, `email_count`,
`unique_recipients`, `external_email_count`, `web_activity_count`,
`unique_domains`, `suspicious_domain_visits`, `device_attach_count`, `active_hours`

## Requirements Traceability
| Code Module             | SRS Requirement            |
|-------------------------|---------------------------|
| logs/preprocessing.py   | SR-1.1, SR-1.2, SR-2.1    |
| detection/feature_extraction.py | SR-2.2, SR-2.3   |
| detection/anomaly_detection.py  | SR-3.1, SR-3.2, SR-3.3 |
| detection/anomaly_detection.py  | SR-4.1, SR-4.2, SR-4.3 |
| alerts/explainability.py | SR-5.1, SR-5.2, SR-5.3   |
| alerts/mitre_mapping.py  | SR-6.1, SR-6.2, SR-6.3   |
| alerts/alert_generator.py | SR-9.1, BR-6             |
| accounts/models.py       | SEC-8, SEC-9, SEC-10, SEC-11, SEC-12 |
