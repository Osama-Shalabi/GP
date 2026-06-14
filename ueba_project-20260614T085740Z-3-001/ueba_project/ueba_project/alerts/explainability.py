"""
alerts/explainability.py
ExplainabilityService — generates human-readable alert explanations.
Implements SR-5.1 (identify contributing features), SR-5.2 (attach explanations).
Maps to ExplainabilityService in server-side class diagram.

Feature keys align with the v2 model feature set (ml_features_v2.json).
"""

# Thresholds for flagging each feature as a contributor
# Format: feature_key -> (threshold, human-readable template)
FEATURE_EXPLANATIONS = {
    # Logon / access
    'after_hours_logons':          (2,   "After-hours logon activity detected ({value} events)"),
    'total_after_hours':           (5,   "Sustained after-hours activity across event types ({value} events)"),
    'logon_hour_mean':             (20,  "Unusual mean logon hour ({value:.1f}h — expected 08–17)"),
    'logon_count':                 (20,  "Abnormally high logon frequency ({value} logons)"),
    # USB / device
    'usb_connects':                (1,   "USB device connection detected ({value} connects)"),
    'usb_after_hours':             (1,   "USB connections during after-hours window ({value})"),
    # File
    'file_copies_total':           (10,  "High volume of file copies ({value} files)"),
    'file_sensitive_copies':       (1,   "Sensitive files copied ({value} files)"),
    'file_after_hours':            (5,   "File activity outside business hours ({value} events)"),
    # Email
    'emails_external':             (10,  "High volume of external emails sent ({value} emails)"),
    'emails_with_attachment':      (5,   "Multiple emails with attachments sent ({value})"),
    'email_size_total':            (10_000_000, "Abnormally large total email size ({value:.0f} bytes)"),
    # Web
    'http_leak_site':              (1,   "Access to known data-leak / paste sites ({value} visits)"),
    'http_job_search':             (3,   "Job-search activity detected ({value} sessions)"),
    'http_hack':                   (1,   "Access to hacking/exploit sites detected ({value} visits)"),
    # Cross-source co-occurrence
    'usb_AND_afterhours':          (1,   "USB activity combined with after-hours presence ({value})"),
    'usb_AND_sensitive_file':      (1,   "USB activity combined with sensitive file access ({value})"),
    'external_AND_attachment':     (2,   "External emails with attachments — exfil pattern ({value})"),
    'jobsearch_AND_filecopy':      (1,   "Job-search combined with file copy — resignation exfil risk ({value})"),
    'triple_exfil_signal':         (1,   "Triple exfil signal: USB + sensitive file + external email ({value})"),
    'exfil_risk_score':            (0.3, "Composite exfil risk score elevated ({value:.3f})"),
    # Lateral movement
    'unique_pcs_used':             (5,   "Activity from many different workstations ({value} PCs)"),
    'crossmachine_AND_afterhours': (1,   "Cross-machine access during after-hours ({value})"),
    # Legacy compat (old feature names accepted for backward compatibility)
    'failed_logon_count':          (3,   "Multiple failed login attempts ({value} failures)"),
    'removable_media_activity':    (1,   "Removable media usage detected ({value} events)"),
    'large_file_transfers':        (1,   "Large file transfers detected ({value} files)"),
    'suspicious_domain_visits':    (1,   "Access to suspicious web domains ({value} visits)"),
    'weekend_logons':              (1,   "Logon activity during weekend ({value} events)"),
    'file_access_count':           (50,  "Unusually high file access count ({value} files)"),
    'unique_files':                (30,  "Access to large number of unique files ({value})"),
    'external_email_count':        (10,  "High volume of external emails ({value} emails)"),
    'device_attach_count':         (2,   "Multiple removable devices attached ({value})"),
}


def generate_explanation(features: dict, anomaly_score: float) -> dict:
    """
    Produces a structured explanation dict for an alert.
    Returns:
        {
          'summary': str,
          'contributing_factors': [{'feature': str, 'value': float, 'description': str}],
          'risk_level_reason': str,
          'top_concern': str,
          'total_contributing_factors': int,
        }
    """
    contributing = []
    for feat_key, (threshold, template) in FEATURE_EXPLANATIONS.items():
        val = features.get(feat_key, 0)
        try:
            fval = float(val)
        except (TypeError, ValueError):
            continue
        if fval >= threshold:
            try:
                description = template.format(value=fval)
            except Exception:
                description = template.replace('{value}', str(fval))
            contributing.append({
                'feature': feat_key,
                'value': fval,
                'threshold': threshold,
                'description': description,
            })

    # Sort by deviation ratio (highest ratio above threshold first)
    contributing.sort(
        key=lambda x: x['value'] / max(x['threshold'], 1e-9),
        reverse=True
    )

    top_concern = contributing[0]['description'] if contributing else "General behavioral deviation"

    # Score is stored as 0–100 scale in DetectionOutput; accept both scales
    score_pct = anomaly_score if anomaly_score > 1 else anomaly_score * 100

    if score_pct >= 85:
        risk_reason = "Cumulative anomaly score exceeds critical threshold (85/100). Immediate SOC review required."
    elif score_pct >= 70:
        risk_reason = "Anomaly score is high. Multiple suspicious behavioral patterns detected."
    elif score_pct >= 41.28:
        risk_reason = "Moderate behavioral deviation. Monitor closely for escalation."
    else:
        risk_reason = "Low-level anomaly detected. Routine monitoring advised."

    factor_count = len(contributing)
    summary = (
        f"User exhibited {factor_count} suspicious behavioral indicator(s) "
        f"with a cumulative risk score of {score_pct:.1f}/100. "
        f"Primary concern: {top_concern}."
    )

    return {
        'summary': summary,
        'contributing_factors': contributing,
        'risk_level_reason': risk_reason,
        'top_concern': top_concern,
        'total_contributing_factors': factor_count,
    }
