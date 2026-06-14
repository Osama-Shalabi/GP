# Frontend README

This frontend is a static web client for the UEBA backend API. It is built with plain `HTML`, `CSS`, and `JavaScript`, and it is served separately from the Django backend.

## Run Setup

- Frontend:
  - From this folder, run `python -m http.server 5500`
  - Main URLs:
    - `http://127.0.0.1:5500/index.html`
    - `http://127.0.0.1:5500/overview.html`
- Backend:
  - Expected base API: `http://127.0.0.1:8000/api`

## Shared Frontend Behavior

- Authentication:
  - The login page stores `token` and `uebaUser` in `localStorage`.
  - Protected pages check for `token`. If it is missing, they redirect to `index.html`.
- API access:
  - Every protected page sends `Authorization: Token <token>`.
  - Most pages use a local `fetchJson()` helper to centralize API calls and handle `401`.
- Navigation:
  - Sidebar exists on all main pages.
  - The hamburger button toggles sidebar collapse.
  - On small screens, pages auto-collapse the sidebar.
- Styling:
  - `dashboard.css` is the shared shell/layout stylesheet.
  - Page-specific CSS files extend the shared shell.

## File Map

- `index.html`, `styles.css`, `app.js`
  - Login page
- `overview.html`, `overview.css`, `overview.js`
  - Main dashboard overview page
- `dashboard.html`, `dashboard.css`, `dashboard.js`
  - Log upload page
- `detection.html`, `detection.css`, `detection.js`
  - Detection controls page
- `alerts.html`, `alerts.css`, `alerts.js`
  - Alerts dashboard page
- `alert-detail.html`, `alert-detail.css`, `alert-detail.js`
  - Alert detail / investigation page
- `settings.html`, `settings.css`, `settings.js`
  - Admin settings page

## Page 1: Login

- Files:
  - `index.html`
  - `styles.css`
  - `app.js`
- Purpose:
  - Authenticate the user and start the frontend session.
- API used:
  - `POST /api/auth/login/`
- Main logic:
  - Reads `username` and `password`.
  - Sends JSON login request to the backend.
  - On success:
    - saves `token`
    - saves `uebaUser`
    - redirects to `overview.html`
  - On failure:
    - shows backend validation or error message
- Features:
  - Inline success and error messages
  - Disabled submit button while request is running
- Notes:
  - The backend login remains username-based, not email-based.

## Page 2: Dashboard Overview

- Files:
  - `overview.html`
  - `overview.css`
  - `overview.js`
- Purpose:
  - Show the most important cross-page information in one place:
    - alert pressure
    - detection readiness
    - recent activity
    - risk overview
- APIs used:
  - `GET /api/stats/`
  - `GET /api/alerts/summary/`
  - `GET /api/alerts/`
  - `GET /api/alerts/?date_from=<today>&date_to=<today>`
  - `GET /api/logs/`
  - `GET /api/detection/risk/`
  - `GET /api/detection/outputs/`
  - `GET /api/detection/models/status/`
  - `POST /api/detection/run/`
- Main logic:
  - Loads all major overview datasets in parallel.
  - Calculates derived values on the client:
    - average risk score
    - high-risk user count
    - latest detection output
  - Renders:
    - summary cards
    - detection status block
    - recent alerts
    - recent uploads
    - top affected users
    - highest-risk windows
    - system coverage
  - `Run Detection` opens a menu of model choices:
    - `ensemble`
    - `isolation_forest`
    - `lof`
    - `rule_based`
  - After a detection run, the page refreshes its metrics.
- Features:
  - Detection model dropdown menu on button click
  - Recent alert links open `alert-detail.html?id=<id>`
  - Quick links to alerts page and log upload page
  - Status messaging for success, idle, running, and error states
- Important frontend-derived behavior:
  - High-risk users are computed from risk rows where severity is `high` or `critical`
  - Recent uploads and recent alerts are sorted client-side by date

## Page 3: Log Upload

- Files:
  - `dashboard.html`
  - `dashboard.css`
  - `dashboard.js`
- Purpose:
  - Upload raw CSV logs and review upload history.
- APIs used:
  - `GET /api/logs/`
  - `POST /api/logs/upload/`
- Main logic:
  - Loads upload history from the backend and paginates it client-side.
  - Supports file selection from:
    - file picker
    - drag and drop
  - Before upload, tries to infer `source_type` from filename using keyword matching.
  - Allowed inferred source types:
    - `logon`
    - `file`
    - `email`
    - `web`
    - `device`
  - Sends `FormData` with:
    - `file`
    - `source_type`
- Features:
  - Validation panel with three visible states:
    - schema valid
    - required fields present
    - normalization ready
  - Upload history table with client-side pagination
  - Visual status formatting for upload state
  - Cancel/reset current selected file
  - Direct sidebar navigation to overview page
- Important limitation:
  - `source_type` is inferred from the filename, not selected manually.
  - If the filename does not contain recognizable keywords, upload is blocked on the frontend.

## Page 4: Detection Controls

- Files:
  - `detection.html`
  - `detection.css`
  - `detection.js`
- Purpose:
  - Trigger anomaly detection manually and inspect system detection status.
- APIs used:
  - `POST /api/detection/run/`
  - `GET /api/detection/outputs/`
  - `GET /api/detection/models/status/`
  - `GET /api/detection/risk/`
  - `GET /api/detection/risk/?severity=high`
  - `GET /api/detection/risk/?severity=critical`
  - `GET /api/alerts/summary/`
  - `GET /api/alerts/?date_from=<today>&date_to=<today>`
  - `GET /api/stats/`
- Main logic:
  - Reads the detection mode selected by the user.
  - Sends it to the backend through `POST /api/detection/run/`.
  - Refreshes metrics after the run completes.
  - Uses detection outputs and model status to determine visual state:
    - idle
    - running
    - ready
    - failed
  - Progress bar is UI-driven, not true backend step-tracking.
- Features:
  - Manual start detection button
  - Refresh results button
  - Detection mode selector:
    - `ensemble`
    - `isolation_forest`
    - `lof`
    - `rule_based`
  - Toggle switches for:
    - temporal aggregation
    - MITRE mapping
    - false positive reduction
  - Status card
  - Summary metric cards
  - `High Risk Users` panel
- Important note:
  - The three toggle switches are currently visual/frontend controls only.
  - They do not change backend API parameters in the current implementation.
  - The `High Risk Users` list is built from `GET /api/detection/risk/` and ranked client-side by:
    - severity
    - risk score
    - anomaly count
  - The list shows:
    - `user_id`
    - risk window
    - severity
    - risk score
    - anomaly count
    - peak score

## Page 5: Alerts Dashboard

- Files:
  - `alerts.html`
  - `alerts.css`
  - `alerts.js`
- Purpose:
  - Review alerts, filter them, inspect summary information, and navigate to alert details.
- APIs used:
  - `GET /api/alerts/`
  - `GET /api/alerts/summary/`
  - `GET /api/alerts/<id>/`
  - `GET /api/alerts/export/?format=csv|json`
  - `GET /api/alerts/?date_from=<today>&date_to=<today>`
- Main logic:
  - Loads alert summary and alert list separately.
  - Supports backend filtering for:
    - severity
    - user
    - status
    - last N days
  - Supports extra client-side search by:
    - alert id
    - formatted `ALT-xxxx`
    - user id
  - Fetches alert detail lazily and caches it in `alertDetailsCache`.
  - Uses detail data to enrich the list with:
    - MITRE technique text
    - lower “Alerts Summary” event rows
- Features:
  - Search input
  - Filter row
  - Main paginated alerts table
  - Right-side alert summary panel
  - Export selector
  - Lower detail summary table
  - Direct navigation to `alert-detail.html?id=<id>`
- Important frontend-derived behavior:
  - MITRE technique shown in the main table is loaded from the first MITRE mapping in the detailed alert response.
  - Event text and source type in the lower table are inferred from the alert explanation payload.

## Page 6: Alert Detail

- Files:
  - `alert-detail.html`
  - `alert-detail.css`
  - `alert-detail.js`
- Purpose:
  - Investigate one specific alert in detail.
- APIs used:
  - `GET /api/alerts/<id>/`
  - `PATCH /api/alerts/<id>/`
  - `GET /api/logs/normalized/?user_id=<user_id>`
- Main logic:
  - Reads alert id from query string:
    - `alert-detail.html?id=<id>`
  - Loads full alert detail from the backend.
  - Loads normalized records for the same user.
  - Uses both datasets to build:
    - header summary
    - behavior evidence
    - contributing factors
    - MITRE ATT&CK mapping
    - raw log snippets inside the alert window
  - Filters normalized records by:
    - `window_start`
    - `window_end`
- Features:
  - Back button to alerts page
  - Mark as Investigating
  - Close Alert
  - Export current alert as JSON file
  - Behavior evidence cards
  - MITRE mapping cards with outbound links
  - Raw log snippet table
- Important frontend-derived behavior:
  - “Anomaly Score” is displayed from `confidence * 100`
  - Evidence records are chosen heuristically by matching contributing factor names to normalized log source types
  - Event text for raw log rows is built from `metadata` fields

## Page 7: Settings

- Files:
  - `settings.html`
  - `settings.css`
  - `settings.js`
- Purpose:
  - Provide admin-only management tools for analysts and system audit review.
- APIs used:
  - `GET /api/auth/users/`
  - `POST /api/auth/users/`
  - `GET /api/auth/audit-logs/`
- Main logic:
  - Verifies the logged-in role from `uebaUser` in `localStorage`.
  - If the user is an admin, loads analysts and audit logs in parallel.
  - If the user is an analyst, shows only the audit logs section.
  - If the user is neither admin nor analyst, shows an access-restricted state.
  - Re-renders the audit log table client-side when the display limit changes.
- Features:
  - `Add Analyst` form
  - Password validation rules:
    - at least 12 characters
    - at least 1 lowercase letter
    - at least 1 uppercase letter
    - at least 1 digit
    - at least 1 special character
    - confirmation must match
  - Existing analysts list
  - Audit logs table
  - Admin-only audit log user filter
  - `Refresh Logs` button
  - Audit log display limit control beside `Refresh Logs`:
    - `5`
    - `10`
    - `20`
    - `50`
- Important frontend-derived behavior:
  - Admins can filter audit logs by selected user through the audit-log header control.
  - Analysts can inspect only their own audit logs; the backend scopes the result set automatically and the user filter is hidden.
  - Audit logs are refetched when the selected user changes or when `Refresh Logs` is used, then trimmed client-side according to the selected row count.
  - Analyst creation is forced to role `analyst` from the frontend.

## Shared API Summary

- Authentication:
  - `POST /api/auth/login/`
  - `GET /api/auth/users/`
  - `POST /api/auth/users/`
  - `GET /api/auth/audit-logs/`
- Core:
  - `GET /api/stats/`
- Logs:
  - `GET /api/logs/`
  - `POST /api/logs/upload/`
  - `GET /api/logs/normalized/?user_id=<user_id>`
- Detection:
  - `POST /api/detection/run/`
  - `GET /api/detection/outputs/`
  - `GET /api/detection/risk/`
  - `GET /api/detection/risk/?severity=high`
  - `GET /api/detection/risk/?severity=critical`
  - `GET /api/detection/models/status/`
- Alerts:
  - `GET /api/alerts/`
  - `GET /api/alerts/<id>/`
  - `PATCH /api/alerts/<id>/`
  - `GET /api/alerts/summary/`
  - `GET /api/alerts/export/?export_format=csv|json`

## Current Frontend Assumptions

- Backend is running on `127.0.0.1:8000`
- Frontend is running on `127.0.0.1:5500`
- Token auth is already enabled in the backend
- CORS is already configured in the backend

## Known Implementation Notes

- The frontend is API-driven but not framework-based.
- Some UI values are inferred client-side because the backend does not expose them directly in list endpoints.
- The overview page is the main entry page after login.
- `dashboard.html` is specifically the log upload page, even though the sidebar label for the actual main dashboard points to `overview.html`.
