"""
logs/preprocessing.py
PreprocessorNormalizer — validates and normalizes raw CSV logs.
Implements SR-1.2 (validation), SR-2.1 (preprocessing), SR-2.2 (aggregation).
Maps to the PreprocessorNormalizer class in server-side class diagram.
"""
import csv
import json
import io
import os
from datetime import datetime
from datetime import timezone as dt_timezone
from django.conf import settings
from django.utils import timezone
from .models import RawLogFile, NormalizedLogRecord

# Required columns per source type (SR-1.1)
REQUIRED_COLUMNS = {
    'logon':  ['user', 'date', 'activity'],
    'file':   ['user', 'date', 'filename', 'activity'],
    'email':  ['user', 'date', 'to', 'activity'],
    'web':    ['user', 'date', 'url', 'activity'],
    'device': ['user', 'date', 'activity'],
}

DATE_FORMATS = [
    '%m/%d/%Y %H:%M:%S',
    '%Y-%m-%d %H:%M:%S',
    '%m/%d/%Y %H:%M',
    '%Y-%m-%dT%H:%M:%S',
    '%m/%d/%Y',
    '%Y-%m-%d',
]


def parse_date(date_str):
    """Try multiple date formats common in CERT dataset."""
    for fmt in DATE_FORMATS:
        try:
            dt = datetime.strptime(date_str.strip(), fmt)
            # return timezone.make_aware(dt, timezone.utc)
            return timezone.make_aware(dt, dt_timezone.utc)
        except ValueError:
            continue
    return None


def validate_log_file(file_obj, source_type):
    """
    Validates CSV structure and returns (is_valid, errors, rows).
    Implements SR-1.2.
    """
    errors = []
    rows = []
    required = REQUIRED_COLUMNS.get(source_type, [])

    try:
        content = file_obj.read().decode('utf-8', errors='replace')
        reader = csv.DictReader(io.StringIO(content))
        headers = [h.lower().strip() for h in (reader.fieldnames or [])]

        missing = [col for col in required if col not in headers]
        if missing:
            errors.append(f"Missing required columns: {', '.join(missing)}")
            return False, errors, []

        for i, row in enumerate(reader, start=2):
            row_clean = {k.lower().strip(): v.strip() for k, v in row.items() if k}
            rows.append(row_clean)
            if i > 100002:  # Soft limit for validation pass
                break

    except Exception as e:
        errors.append(f"File parsing error: {str(e)}")
        return False, errors, []

    if not rows:
        errors.append("File contains no data rows.")
        return False, errors, []

    return len(errors) == 0, errors, rows


def normalize_and_store(raw_log_file: RawLogFile, rows: list):
    """
    Converts raw rows → NormalizedLogRecord objects.
    Implements SR-2.1, SR-2.2.
    Bulk-inserts for performance.
    """
    records = []
    skipped = 0

    for row in rows:
        # Parse timestamp
        date_val = row.get('date', '') or row.get('timestamp', '') or row.get('time', '')
        event_time = parse_date(date_val)
        if not event_time:
            skipped += 1
            continue

        # Pseudonymize: keep user ID as-is from dataset (supports SEC-4)
        user_id = row.get('user', '').strip()
        if not user_id:
            skipped += 1
            continue

        # Build flexible metadata dict
        metadata = {k: v for k, v in row.items()
                    if k not in ('user', 'date', 'timestamp', 'time') and v}

        records.append(NormalizedLogRecord(
            raw_log_file=raw_log_file,
            user_id=user_id,
            event_time=event_time,
            source_type=raw_log_file.source_type,
            metadata=metadata,
        ))

    # Bulk insert in batches
    BATCH = 1000
    for i in range(0, len(records), BATCH):
        NormalizedLogRecord.objects.bulk_create(records[i:i+BATCH])

    return len(records), skipped


def process_uploaded_file(raw_log_file_id: int):
    """
    Full pipeline: validate → normalize → update status.
    Called after file save (can be run async via Celery in production).
    """
    raw_log = RawLogFile.objects.get(id=raw_log_file_id)
    raw_log.status = RawLogFile.STATUS_PROCESSING
    raw_log.save(update_fields=['status'])

    try:
        file_path = os.path.join(settings.RAW_LOGS_DIR, raw_log.path)
        with open(file_path, 'rb') as f:
            is_valid, errors, rows = validate_log_file(f, raw_log.source_type)

        if not is_valid:
            raw_log.status = RawLogFile.STATUS_ERROR
            raw_log.validation_errors = errors
            raw_log.save(update_fields=['status', 'validation_errors'])
            return False, errors

        raw_log.status = RawLogFile.STATUS_VALID
        raw_log.save(update_fields=['status'])

        count, skipped = normalize_and_store(raw_log, rows)
        raw_log.row_count = count
        raw_log.notes = f"Normalized {count} records. Skipped {skipped} invalid rows."
        raw_log.status = RawLogFile.STATUS_COMPLETE
        raw_log.save(update_fields=['row_count', 'notes', 'status'])

        return True, []

    except Exception as e:
        raw_log.status = RawLogFile.STATUS_ERROR
        raw_log.validation_errors = [str(e)]
        raw_log.save(update_fields=['status', 'validation_errors'])
        return False, [str(e)]
