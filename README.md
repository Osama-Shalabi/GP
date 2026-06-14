# GP

This repository contains the UEBA graduation project, including:

- Django backend
- static frontend
- ML artifacts
- charts and documentation

## Run the Backend

1. Go to the backend project folder:

```bash
cd ueba_project-20260614T085740Z-3-001/ueba_project/ueba_project
```

2. Activate the Linux virtual environment:

```bash
source ../.venv/bin/activate
```

3. Start Django:

```bash
python manage.py runserver 127.0.0.1:8000
```

## Run the Frontend

1. Go to the frontend folder:

```bash
cd frontend-20260525T084759Z-3-001/frontend
```

2. Start the static server:

```bash
python3 -m http.server 5500
```

## Open in Browser

- Frontend: `http://127.0.0.1:5500`
- Backend health endpoint: `http://127.0.0.1:8000/api/health/`

## Notes

- These commands are meant to be run from the repository root.
- The backend uses the local project virtual environment.
- If needed, log in again after switching backend databases or environments.
