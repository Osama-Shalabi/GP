"""
detection/feature_extraction.py
FeatureExtractionEngine — builds daily behavioral profiles from normalized logs.
Implements SR-2.1, SR-2.2. Maps to FeatureExtractionEngine class in server-side diagram.

Features extracted per user per day match the v2 model feature set (54 features):
  Base (27): logon_count, after_hours_logons, unique_pcs_used, session_hours_total,
             logon_hour_mean, usb_connects, usb_after_hours, file_copies_total,
             file_sensitive_copies, file_after_hours, http_requests, http_job_search,
             http_leak_site, http_hack, emails_sent, emails_with_attachment,
             emails_external, email_size_total, total_after_hours, exfil_risk_score,
             + 7 cross-source co-occurrence features
  Deviation (27): *_dev variants (deviation from user baseline)
"""
from collections import defaultdict
from datetime import date, timedelta
from django.db.models import Avg
from logs.models import NormalizedLogRecord
from .models import DailyProfile

SENSITIVE_KEYWORDS = [
    'confidential', 'secret', 'private', 'classified', 'restricted',
    'salary', 'finance', 'personnel', 'hr', 'legal',
]

JOB_SEARCH_KEYWORDS = [
    'linkedin', 'indeed', 'glassdoor', 'monster', 'careerbuilder',
    'jobs', 'resume', 'cv', 'hiring', 'career',
]

LEAK_SITE_KEYWORDS = [
    'wikileaks', 'pastebin', 'ghostbin', 'hastebin', 'dropcanvas',
    'anonymousfiles', 'anonfiles', '0bin', 'privatebin',
]

HACK_KEYWORDS = [
    'exploit', 'hacking', 'darkweb', 'darknet', 'torrent', 'piracy',
    'cracking', 'metasploit', 'kalilinux', 'hackforums',
]

BUSINESS_HOURS = range(8, 18)  # 08:00 – 17:59


def is_after_hours(hour: int) -> bool:
    return hour not in BUSINESS_HOURS


def is_weekend(dt) -> bool:
    return dt.weekday() >= 5  # Saturday=5, Sunday=6


def _is_sensitive_file(filename: str) -> bool:
    fname = (filename or '').lower()
    return any(kw in fname for kw in SENSITIVE_KEYWORDS)


def extract_features_for_user_day(user_id: str, target_date: date) -> dict:
    """
    Queries all normalized records for a user on a specific date
    and returns a flat feature dictionary matching the v2 model feature set.
    """
    records = NormalizedLogRecord.objects.filter(
        user_id=user_id,
        event_time__date=target_date
    )

    f = {
        'total_events': 0,
        # Logon
        'logon_count': 0,
        'after_hours_logons': 0,
        'unique_pcs_used': 0,
        'session_hours_total': 0.0,
        'logon_hour_mean': 0.0,
        # USB / Device
        'usb_connects': 0,
        'usb_after_hours': 0,
        # File
        'file_copies_total': 0,
        'file_sensitive_copies': 0,
        'file_after_hours': 0,
        # HTTP / Web
        'http_requests': 0,
        'http_job_search': 0,
        'http_leak_site': 0,
        'http_hack': 0,
        # Email
        'emails_sent': 0,
        'emails_with_attachment': 0,
        'emails_external': 0,
        'email_size_total': 0.0,
        # Temporal composite
        'total_after_hours': 0,
        # Exfil composite (computed below)
        'exfil_risk_score': 0.0,
        # Cross-source co-occurrence features
        'usb_AND_afterhours': 0,
        'usb_AND_sensitive_file': 0,
        'external_AND_attachment': 0,
        'jobsearch_AND_filecopy': 0,
        'triple_exfil_signal': 0,
        'crossmachine_AND_afterhours': 0,
        'exfil_pressure': 0.0,
        # Legacy compat fields (not in model, kept for explainability/MITRE)
        'after_hours_logons': 0,
        'failed_logon_count': 0,
        'unique_pcs': 0,
        'removable_media_activity': 0,
        'large_file_transfers': 0,
        'email_count': 0,
        'unique_recipients': 0,
        'external_email_count': 0,
        'web_activity_count': 0,
        'unique_domains': 0,
        'suspicious_domain_visits': 0,
        'device_attach_count': 0,
        'active_hours': 0,
        'file_access_count': 0,
        'unique_files': 0,
    }

    pcs = set()
    files = set()
    recipients = set()
    domains = set()
    hours = set()
    logon_hours_list = []

    for rec in records:
        f['total_events'] += 1
        meta = rec.metadata
        hour = rec.event_time.hour
        hours.add(hour)
        after = is_after_hours(hour)
        src = rec.source_type

        if src == 'logon':
            f['logon_count'] += 1
            f['email_count'] = f.get('email_count', 0)  # no-op, just compat
            logon_hours_list.append(hour)
            activity = meta.get('activity', '').lower()
            if 'fail' in activity or 'logoff' in activity:
                f['failed_logon_count'] = f.get('failed_logon_count', 0) + 1
            pc = meta.get('pc') or meta.get('machine') or meta.get('hostname')
            if pc:
                pcs.add(pc)
            if after:
                f['after_hours_logons'] += 1
                f['total_after_hours'] += 1
            if is_weekend(rec.event_time):
                f['weekend_logons'] = f.get('weekend_logons', 0) + 1
            # session_hours_total: accumulate from duration field if present
            duration = meta.get('duration_hours') or meta.get('session_hours', 0)
            try:
                f['session_hours_total'] += float(duration)
            except (ValueError, TypeError):
                pass

        elif src in ('device', 'usb'):
            f['usb_connects'] += 1
            f['device_attach_count'] = f.get('device_attach_count', 0) + 1
            f['removable_media_activity'] = f.get('removable_media_activity', 0) + 1
            if after:
                f['usb_after_hours'] += 1
                f['total_after_hours'] += 1

        elif src == 'file':
            f['file_copies_total'] += 1
            f['file_access_count'] = f.get('file_access_count', 0) + 1
            fname = meta.get('filename', '') or meta.get('to', '')
            if fname:
                files.add(fname)
                if _is_sensitive_file(fname):
                    f['file_sensitive_copies'] += 1
            activity = meta.get('activity', '').lower()
            if 'usb' in activity or 'removable' in activity or 'device' in activity:
                f['removable_media_activity'] = f.get('removable_media_activity', 0) + 1
            if after:
                f['file_after_hours'] += 1
                f['total_after_hours'] += 1
            size = meta.get('size', 0)
            try:
                if float(size) > 50_000_000:
                    f['large_file_transfers'] = f.get('large_file_transfers', 0) + 1
            except (ValueError, TypeError):
                pass

        elif src == 'email':
            f['emails_sent'] += 1
            f['email_count'] = f.get('email_count', 0) + 1
            to_field = meta.get('to', '')
            has_attach = bool(meta.get('attachments') or meta.get('has_attachment'))
            if has_attach:
                f['emails_with_attachment'] += 1
            size = meta.get('size', 0)
            try:
                f['email_size_total'] += float(size)
            except (ValueError, TypeError):
                pass
            if to_field:
                for addr in to_field.split(';'):
                    a = addr.strip()
                    if a:
                        recipients.add(a)
                        if not a.endswith(('.edu', '.local', '.internal')):
                            f['emails_external'] += 1
                            f['external_email_count'] = f.get('external_email_count', 0) + 1
            if after:
                f['total_after_hours'] += 1

        elif src == 'web':
            f['http_requests'] += 1
            f['web_activity_count'] = f.get('web_activity_count', 0) + 1
            url = meta.get('url', '').lower()
            domain = url.split('/')[2] if '//' in url else url.split('/')[0]
            if domain:
                domains.add(domain)
                if any(kw in domain or kw in url for kw in JOB_SEARCH_KEYWORDS):
                    f['http_job_search'] += 1
                if any(kw in domain or kw in url for kw in LEAK_SITE_KEYWORDS):
                    f['http_leak_site'] += 1
                    f['suspicious_domain_visits'] = f.get('suspicious_domain_visits', 0) + 1
                if any(kw in domain or kw in url for kw in HACK_KEYWORDS):
                    f['http_hack'] += 1
                    f['suspicious_domain_visits'] = f.get('suspicious_domain_visits', 0) + 1
            if after:
                f['total_after_hours'] += 1

    # Aggregate set-based counts
    f['unique_pcs_used'] = len(pcs)
    f['unique_pcs'] = len(pcs)
    f['unique_files'] = len(files)
    f['unique_recipients'] = len(recipients)
    f['unique_domains'] = len(domains)
    f['active_hours'] = len(hours)
    f['logon_hour_mean'] = (sum(logon_hours_list) / len(logon_hours_list)) if logon_hours_list else 0.0

    # Cross-source co-occurrence features
    f['usb_AND_afterhours'] = min(f['usb_connects'], f['usb_after_hours'])
    f['usb_AND_sensitive_file'] = min(f['usb_connects'], f['file_sensitive_copies'])
    f['external_AND_attachment'] = min(f['emails_external'], f['emails_with_attachment'])
    f['jobsearch_AND_filecopy'] = min(f['http_job_search'], f['file_copies_total'])
    f['triple_exfil_signal'] = 1 if (f['usb_connects'] > 0 and f['file_sensitive_copies'] > 0 and f['emails_external'] > 0) else 0
    f['crossmachine_AND_afterhours'] = min(f['unique_pcs_used'], 1) * f['after_hours_logons']

    # Exfil composite risk score (weighted sum of exfil signals, [0, 1])
    exfil_raw = (
        f['usb_connects'] * 0.25
        + f['file_sensitive_copies'] * 0.20
        + f['emails_external'] * 0.15
        + f['http_leak_site'] * 0.20
        + f['triple_exfil_signal'] * 0.20
    )
    f['exfil_risk_score'] = min(round(exfil_raw / 10, 4), 1.0)
    f['exfil_pressure'] = f['exfil_risk_score']

    return f


def _get_user_baseline(user_id: str, end_date: date, window_days: int = 30) -> dict:
    """
    Computes rolling mean of each feature over the past window_days for deviation features.
    Returns a dict of {feature: mean_value}.
    """
    from django.db.models import Avg
    start_date = end_date - timedelta(days=window_days)
    profiles = DailyProfile.objects.filter(
        user_id=user_id,
        profile_date__range=[start_date, end_date]
    )
    if not profiles.exists():
        return {}

    # Average each scalar feature across the window
    baseline = {}
    for p in profiles:
        for k, v in p.features.items():
            try:
                baseline[k] = baseline.get(k, [])
                baseline[k].append(float(v))
            except (TypeError, ValueError):
                pass
    return {k: (sum(vals) / len(vals)) for k, vals in baseline.items() if vals}


def build_daily_profiles(start_date: date = None, end_date: date = None):
    """
    Builds DailyProfile records for all users across a date range.
    Includes *_dev deviation features (current - user_mean over trailing 30 days).
    Returns list of created/updated profile IDs.
    """
    if not end_date:
        from django.utils import timezone
        end_date = timezone.now().date()
    if not start_date:
        start_date = end_date - timedelta(days=30)

    users = (
        NormalizedLogRecord.objects
        .filter(event_time__date__range=[start_date, end_date])
        .values_list('user_id', flat=True)
        .distinct()
    )

    profile_ids = []
    current = start_date
    while current <= end_date:
        for user_id in users:
            features = extract_features_for_user_day(user_id, current)
            if features['total_events'] == 0:
                current += timedelta(days=1)
                continue

            # Compute deviation features vs trailing baseline
            baseline = _get_user_baseline(user_id, current - timedelta(days=1))
            dev_features = {}
            base_keys = [k for k in features if not k.endswith('_dev')]
            for k in base_keys:
                val = features.get(k, 0)
                mean = baseline.get(k, 0)
                try:
                    dev_features[f'{k}_dev'] = round(float(val) - float(mean), 4)
                except (TypeError, ValueError):
                    dev_features[f'{k}_dev'] = 0.0

            features.update(dev_features)

            profile, _ = DailyProfile.objects.update_or_create(
                user_id=user_id,
                profile_date=current,
                defaults={'features': features}
            )
            profile_ids.append(profile.id)
        current += timedelta(days=1)

    return profile_ids
