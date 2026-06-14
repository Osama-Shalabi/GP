"""
alerts/alert_generator.py
AlertService — creates AlertRecord entries from risk aggregation results.
Implements SR-5.1–5.3, SR-6.1, SR-9.1. Triggers SIEM forwarding for critical alerts (BR-6).
"""
from django.conf import settings
from detection.models import RiskAggregationResult, DailyProfile
from .models import AlertRecord
from .explainability import generate_explanation
from .mitre_mapping import attach_mitre_to_alert


def get_combined_features(user_id: str, window_start, window_end) -> dict:
    """
    Aggregates features from all daily profiles in the window.
    Used for explanation and MITRE mapping.
    """
    profiles = DailyProfile.objects.filter(
        user_id=user_id,
        profile_date__range=[window_start, window_end]
    )

    combined = {}
    for profile in profiles:
        for key, val in profile.features.items():
            try:
                combined[key] = combined.get(key, 0) + float(val)
            except (ValueError, TypeError):
                pass
    return combined


def generate_alerts_from_risk(risk_result_ids: list) -> list:
    """
    For each RiskAggregationResult:
      1. Build explanation from feature data
      2. Map to MITRE ATT&CK
      3. Create AlertRecord
      4. Forward critical alerts to SIEM (BR-6)
    Returns list of created alert IDs.
    """
    alert_ids = []
    med_threshold = settings.UEBA_SETTINGS.get('MEDIUM_RISK_THRESHOLD', 40)

    for result_id in risk_result_ids:
        try:
            risk_result = RiskAggregationResult.objects.get(id=result_id)
        except RiskAggregationResult.DoesNotExist:
            continue

        # Only generate alerts above medium threshold (reduce noise)
        if risk_result.risk_score < med_threshold:
            continue

        # Skip if alert already exists for this exact risk result
        if AlertRecord.objects.filter(risk_result=risk_result).exists():
            # Update existing alert severity if score changed
            existing = AlertRecord.objects.filter(risk_result=risk_result).first()
            existing.severity = risk_result.severity
            existing.save(update_fields=['severity', 'updated_at'])
            alert_ids.append(existing.id)
            continue

        # Get aggregated features for explainability
        features = get_combined_features(
            risk_result.user_id,
            risk_result.window_start,
            risk_result.window_end
        )

        # Generate explanation (SR-5.2)
        explanation = generate_explanation(features, risk_result.risk_score)

        # Create alert (SR-5.3)
        alert = AlertRecord.objects.create(
            risk_result=risk_result,
            user_id=risk_result.user_id,
            severity=risk_result.severity,
            confidence=min(risk_result.risk_score / 100, 1.0),
            explanation=explanation,
            status=AlertRecord.STATUS_OPEN,
        )

        # Attach MITRE ATT&CK context (SR-6.1)
        attach_mitre_to_alert(alert, features)

        alert_ids.append(alert.id)

        # Forward critical alerts to SIEM (BR-6: risk_score >= 85)
        critical_t = settings.UEBA_SETTINGS.get('CRITICAL_RISK_THRESHOLD', 85)
        if risk_result.risk_score >= critical_t:
            forward_to_siem(alert)

    return alert_ids


def forward_to_siem(alert: AlertRecord):
    """
    Formats and sends alert to SIEM (SR-9.1, BR-6, SEC-13).
    Currently logs the attempt; real SIEM connector goes here.
    """
    import logging
    import json
    from django.utils import timezone

    logger = logging.getLogger(__name__)
    siem_cfg = settings.SIEM_SETTINGS

    payload = {
        'alert_id': f"ALT-{alert.id:04d}",
        'user_id': alert.user_id,
        'severity': alert.severity,
        'risk_score': alert.risk_result.risk_score,
        'confidence': alert.confidence,
        'summary': alert.explanation.get('summary', ''),
        'mitre_techniques': [
            {'id': m.technique_id, 'name': m.technique_name, 'tactic': m.tactic}
            for m in alert.mitre_techniques.all()
        ],
        'timestamp': timezone.now().isoformat(),
    }

    if siem_cfg.get('ENABLED') and siem_cfg.get('ENDPOINT'):
        try:
            import urllib.request
            data = json.dumps(payload).encode('utf-8')
            req = urllib.request.Request(
                siem_cfg['ENDPOINT'],
                data=data,
                headers={
                    'Content-Type': 'application/json',
                    'Authorization': f"Bearer {siem_cfg.get('API_KEY', '')}",
                },
                method='POST'
            )
            urllib.request.urlopen(req, timeout=5)
            alert.forwarded_to_siem = True
            alert.siem_forwarded_at = timezone.now()
            alert.save(update_fields=['forwarded_to_siem', 'siem_forwarded_at'])
        except Exception as e:
            logger.error(f"SIEM forwarding failed for ALT-{alert.id}: {e}")
    else:
        logger.info(f"[SIEM-DISABLED] Would forward ALT-{alert.id}: {json.dumps(payload)}")
