"""
detection/anomaly_detection.py
Loads pre-trained models: isolation_forest_v2.joblib, lof_model.joblib, feature_scaler_v2.joblib
Falls back to training a new model if files are not found.
"""
import os
import json
import logging
from django.conf import settings
from .models import DailyProfile, DetectionOutput, ModelArtifact

logger = logging.getLogger(__name__)

FEATURE_COLUMNS = [
    'logon_count', 'after_hours_logons', 'unique_pcs_used', 'session_hours_total',
    'logon_hour_mean', 'usb_connects', 'usb_after_hours', 'file_copies_total',
    'file_sensitive_copies', 'file_after_hours', 'http_requests', 'http_job_search',
    'http_leak_site', 'http_hack', 'emails_sent', 'emails_with_attachment',
    'emails_external', 'email_size_total', 'total_after_hours', 'exfil_risk_score',
    'usb_AND_afterhours', 'usb_AND_sensitive_file', 'external_AND_attachment',
    'jobsearch_AND_filecopy', 'triple_exfil_signal', 'crossmachine_AND_afterhours',
    'exfil_pressure',
    'logon_count_dev', 'after_hours_logons_dev', 'unique_pcs_used_dev',
    'session_hours_total_dev', 'logon_hour_mean_dev', 'usb_connects_dev',
    'usb_after_hours_dev', 'file_copies_total_dev', 'file_sensitive_copies_dev',
    'file_after_hours_dev', 'http_requests_dev', 'http_job_search_dev',
    'http_leak_site_dev', 'http_hack_dev', 'emails_sent_dev',
    'emails_with_attachment_dev', 'emails_external_dev', 'email_size_total_dev',
    'total_after_hours_dev', 'exfil_risk_score_dev', 'usb_AND_afterhours_dev',
    'usb_AND_sensitive_file_dev', 'external_AND_attachment_dev',
    'jobsearch_AND_filecopy_dev', 'triple_exfil_signal_dev',
    'crossmachine_AND_afterhours_dev', 'exfil_pressure_dev',
]


def get_model_path(filename):
    return os.path.join(settings.MODEL_STORE_DIR, filename)


def load_feature_columns():
    """
    Load feature list from ml_features_v2.json if available,
    otherwise fall back to the default FEATURE_COLUMNS list.
    """
    path = get_model_path('ml_features_v2.json')
    if os.path.exists(path):
        try:
            with open(path) as f:
                data = json.load(f)
            if isinstance(data, list):
                return data
            if isinstance(data, dict):
                return data.get('features') or data.get('feature_names') or FEATURE_COLUMNS
        except Exception as e:
            logger.warning(f"Could not read ml_features_v2.json: {e}")
    return FEATURE_COLUMNS


def load_scoring_config():
    """Load scoring_config.json thresholds if available."""
    path = get_model_path('scoring_config.json')
    if os.path.exists(path):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Could not read scoring_config.json: {e}")
    return {}


def load_model_metadata():
    """Load model_metadata.json for logging/versioning."""
    path = get_model_path('model_metadata.json')
    if os.path.exists(path):
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def profile_to_vector(features: dict, feature_columns: list) -> list:
    return [float(features.get(col, 0)) for col in feature_columns]


def rule_based_score(features: dict) -> float:
    """Fallback heuristic when no ML model is available."""
    score = 0.0
    score += min(features.get('after_hours_logons', 0) * 5, 20)
    score += min(features.get('usb_connects', 0) * 8, 25)
    score += min(features.get('file_copies_total', 0) * 6, 20)
    score += min(features.get('http_leak_site', 0) * 10, 30)
    score += min(features.get('emails_external', 0) * 2, 15)
    score += min(features.get('http_job_search', 0) * 4, 15)
    score += min(features.get('file_sensitive_copies', 0) * 8, 25)
    score += min(features.get('total_after_hours', 0) * 3, 15)
    return min(score, 100.0)


def _normalize_if_scores(raw_scores, scoring_cfg):
    """
    Normalize Isolation Forest decision_function scores using stored min/max
    from scoring_config.json. Falls back to min-max of current batch.
    Returns scores in [0, 1] (higher = more anomalous).
    """
    import numpy as np
    stored_min = scoring_cfg.get('if_score_raw_min')
    stored_max = scoring_cfg.get('if_score_raw_max')
    if stored_min is not None and stored_max is not None and stored_max != stored_min:
        clipped = np.clip((-raw_scores - stored_min) / (stored_max - stored_min), 0, 1)
        return clipped.tolist()
    mn, mx = raw_scores.min(), raw_scores.max()
    if mx == mn:
        return [0.5] * len(raw_scores)
    return ((mn - raw_scores) / (mx - mn) + 1).tolist()  # invert: lower IF score = more anomalous


def _normalize_lof_scores(raw_scores, scoring_cfg):
    """
    Normalize LOF score_samples output using stored min/max.
    Returns scores in [0, 1] (higher = more anomalous).
    """
    import numpy as np
    stored_min = scoring_cfg.get('lof_score_raw_min')
    stored_max = scoring_cfg.get('lof_score_raw_max')
    if stored_min is not None and stored_max is not None and stored_max != stored_min:
        clipped = np.clip((-raw_scores - stored_min) / (stored_max - stored_min), 0, 1)
        return clipped.tolist()
    mn, mx = raw_scores.min(), raw_scores.max()
    if mx == mn:
        return [0.5] * len(raw_scores)
    return ((mn - raw_scores) / (mx - mn) + 1).tolist()


def _apply_t1_filter(scores, global_threshold, t1_cfg):
    """
    T1 user-relative filter: flag only if score >= global_threshold
    AND score > user_mean + k * user_std.
    When per-user stats are unavailable, falls back to global threshold only.
    """
    import statistics
    k = t1_cfg.get('k', 1.5)
    if len(scores) < 2:
        return [s >= global_threshold for s in scores]
    mean = statistics.mean(scores)
    std = statistics.pstdev(scores)
    return [
        (s >= global_threshold) and (s > mean + k * std)
        for s in scores
    ]


def run_isolation_forest(profile_ids: list = None):
    """
    Loads isolation_forest_v2.joblib + feature_scaler_v2.joblib from storage/models/.
    Falls back to training a new model if files are missing.
    """
    try:
        import joblib
        import numpy as np
    except ImportError:
        logger.warning("joblib/numpy not installed. Using rule-based fallback.")
        return run_rule_based(profile_ids)

    feature_columns = load_feature_columns()
    scoring_cfg = load_scoring_config()
    metadata = load_model_metadata()
    model_version = metadata.get('version', 'v3')

    profiles = DailyProfile.objects.all()
    if profile_ids:
        profiles = profiles.filter(id__in=profile_ids)
    profiles = list(profiles)
    if not profiles:
        return []

    X = np.array([profile_to_vector(p.features, feature_columns) for p in profiles])

    scaler_path = get_model_path('feature_scaler_v2.joblib')
    clf_path    = get_model_path('isolation_forest_v2.joblib')

    scaler_loaded = False
    clf_loaded    = False

    if os.path.exists(scaler_path):
        try:
            scaler = joblib.load(scaler_path)
            X_scaled = scaler.transform(X)
            scaler_loaded = True
            logger.info("Loaded feature_scaler_v2.joblib")
        except Exception as e:
            logger.warning(f"Could not load scaler: {e}")

    if not scaler_loaded:
        from sklearn.preprocessing import StandardScaler
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)
        joblib.dump(scaler, get_model_path('feature_scaler_v2.joblib'))
        logger.info("Trained and saved new scaler")

    if os.path.exists(clf_path):
        try:
            clf = joblib.load(clf_path)
            clf_loaded = True
            logger.info("Loaded isolation_forest_v2.joblib")
        except Exception as e:
            logger.warning(f"Could not load isolation forest: {e}")

    if not clf_loaded:
        from sklearn.ensemble import IsolationForest
        cfg = metadata.get('model_config', {}).get('isolation_forest', {})
        clf = IsolationForest(
            contamination=cfg.get('contamination', 0.12),
            n_estimators=cfg.get('n_estimators', 400),
            max_features=cfg.get('max_features', 0.8),
            bootstrap=cfg.get('bootstrap', True),
            random_state=42,
            n_jobs=-1,
        )
        clf.fit(X_scaled)
        joblib.dump(clf, clf_path)
        logger.info("Trained and saved new IsolationForest")

    raw_scores = clf.score_samples(X_scaled)
    normalized = _normalize_if_scores(raw_scores, scoring_cfg)

    global_threshold = scoring_cfg.get('global_threshold', scoring_cfg.get('alert_threshold', 0.4128))
    t1_cfg = scoring_cfg.get('t1_filter', {})
    if t1_cfg.get('enabled', False):
        is_anomaly_flags = _apply_t1_filter(normalized, global_threshold, t1_cfg)
    else:
        is_anomaly_flags = [s >= global_threshold for s in normalized]

    model_label = f"IsolationForest_{model_version}_{'loaded' if clf_loaded else 'trained'}"

    ModelArtifact.objects.update_or_create(
        name='IsolationForest',
        defaults={
            'artifact_type': ModelArtifact.ARTIFACT_ISOLATION_FOREST,
            'path': 'isolation_forest_v2.joblib',
            'version': model_version,
            'is_active': True,
            'description': f"{'Pre-trained' if clf_loaded else 'Newly trained'} Isolation Forest",
        }
    )
    ModelArtifact.objects.update_or_create(
        name='StandardScaler',
        defaults={
            'artifact_type': ModelArtifact.ARTIFACT_SCALER,
            'path': 'feature_scaler_v2.joblib',
            'version': model_version,
            'is_active': True,
        }
    )

    output_ids = []
    for profile, score, is_anomaly in zip(profiles, normalized, is_anomaly_flags):
        out = DetectionOutput.objects.create(
            daily_profile=profile,
            anomaly_score=round(score * 100, 2),
            confidence=min(score, 1.0),
            model_name=model_label,
            is_anomaly=is_anomaly,
        )
        output_ids.append(out.id)

    return output_ids


def run_lof(profile_ids: list = None):
    """
    Loads lof_model.joblib for Local Outlier Factor scoring.
    Can be used alongside Isolation Forest for ensemble detection.
    """
    try:
        import joblib
        import numpy as np
    except ImportError:
        return run_rule_based(profile_ids)

    feature_columns = load_feature_columns()
    scoring_cfg = load_scoring_config()
    metadata = load_model_metadata()
    model_version = metadata.get('version', 'v3')

    lof_path    = get_model_path('lof_model.joblib')
    scaler_path = get_model_path('feature_scaler_v2.joblib')

    profiles = DailyProfile.objects.all()
    if profile_ids:
        profiles = profiles.filter(id__in=profile_ids)
    profiles = list(profiles)
    if not profiles:
        return []

    X = np.array([profile_to_vector(p.features, feature_columns) for p in profiles])

    if os.path.exists(scaler_path):
        scaler = joblib.load(scaler_path)
        X_scaled = scaler.transform(X)
    else:
        from sklearn.preprocessing import StandardScaler
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)

    if not os.path.exists(lof_path):
        logger.warning("lof_model.joblib not found. Skipping LOF.")
        return []

    lof = joblib.load(lof_path)
    logger.info("Loaded lof_model.joblib")

    try:
        raw_scores = lof.score_samples(X_scaled)
    except Exception as e:
        logger.error(f"LOF prediction failed: {e}")
        return []

    normalized = _normalize_lof_scores(raw_scores, scoring_cfg)

    global_threshold = scoring_cfg.get('global_threshold', 0.4128)
    t1_cfg = scoring_cfg.get('t1_filter', {})
    if t1_cfg.get('enabled', False):
        is_anomaly_flags = _apply_t1_filter(normalized, global_threshold, t1_cfg)
    else:
        is_anomaly_flags = [s >= global_threshold for s in normalized]

    ModelArtifact.objects.update_or_create(
        name='LOF',
        defaults={
            'artifact_type': ModelArtifact.ARTIFACT_LOF,
            'path': 'lof_model.joblib',
            'version': model_version,
            'is_active': True,
            'description': 'Pre-trained Local Outlier Factor (novelty=True)',
        }
    )

    output_ids = []
    for profile, score, is_anomaly in zip(profiles, normalized, is_anomaly_flags):
        out = DetectionOutput.objects.create(
            daily_profile=profile,
            anomaly_score=round(score * 100, 2),
            confidence=min(score, 1.0),
            model_name=f'LOF_{model_version}_loaded',
            is_anomaly=is_anomaly,
        )
        output_ids.append(out.id)

    return output_ids


def run_ensemble(profile_ids: list = None):
    """
    Runs both Isolation Forest + LOF and blends scores per scoring_config weights.
    IF weight=0.30, LOF weight=0.70. Applies T1 user-relative filter.
    Best accuracy — use this when both models are loaded.
    """
    try:
        import joblib
        import numpy as np
    except ImportError:
        return run_rule_based(profile_ids)

    feature_columns = load_feature_columns()
    scoring_cfg = load_scoring_config()
    metadata = load_model_metadata()
    model_version = metadata.get('version', 'v3')

    scaler_path = get_model_path('feature_scaler_v2.joblib')
    clf_path    = get_model_path('isolation_forest_v2.joblib')
    lof_path    = get_model_path('lof_model.joblib')

    profiles = DailyProfile.objects.all()
    if profile_ids:
        profiles = profiles.filter(id__in=profile_ids)
    profiles = list(profiles)
    if not profiles:
        return []

    X = np.array([profile_to_vector(p.features, feature_columns) for p in profiles])

    if os.path.exists(scaler_path):
        scaler = joblib.load(scaler_path)
        X_scaled = scaler.transform(X)
    else:
        from sklearn.preprocessing import StandardScaler
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)

    # Ensemble weights from scoring_config
    if_weight  = scoring_cfg.get('if_weight',  0.30)
    lof_weight = scoring_cfg.get('lof_weight', 0.70)

    scores_if  = None
    scores_lof = None

    if os.path.exists(clf_path):
        try:
            clf = joblib.load(clf_path)
            raw = clf.score_samples(X_scaled)
            scores_if = _normalize_if_scores(raw, scoring_cfg)
        except Exception as e:
            logger.warning(f"IF load failed: {e}")

    if os.path.exists(lof_path):
        try:
            lof = joblib.load(lof_path)
            raw = lof.score_samples(X_scaled)
            scores_lof = _normalize_lof_scores(raw, scoring_cfg)
        except Exception as e:
            logger.warning(f"LOF load failed: {e}")

    global_threshold = scoring_cfg.get('global_threshold', 0.4128)
    t1_cfg = scoring_cfg.get('t1_filter', {})

    output_ids = []

    if scores_if and scores_lof:
        blended = [round(if_weight * s_if + lof_weight * s_lof, 6)
                   for s_if, s_lof in zip(scores_if, scores_lof)]
        if t1_cfg.get('enabled', False):
            is_anomaly_flags = _apply_t1_filter(blended, global_threshold, t1_cfg)
        else:
            is_anomaly_flags = [s >= global_threshold for s in blended]
        model_label = f'Ensemble_IF+LOF_{model_version}'
        final_scores = blended
    elif scores_if:
        if t1_cfg.get('enabled', False):
            is_anomaly_flags = _apply_t1_filter(scores_if, global_threshold, t1_cfg)
        else:
            is_anomaly_flags = [s >= global_threshold for s in scores_if]
        model_label = f'IsolationForest_{model_version}'
        final_scores = scores_if
    elif scores_lof:
        if t1_cfg.get('enabled', False):
            is_anomaly_flags = _apply_t1_filter(scores_lof, global_threshold, t1_cfg)
        else:
            is_anomaly_flags = [s >= global_threshold for s in scores_lof]
        model_label = f'LOF_{model_version}'
        final_scores = scores_lof
    else:
        for profile in profiles:
            score = rule_based_score(profile.features)
            out = DetectionOutput.objects.create(
                daily_profile=profile,
                anomaly_score=score,
                confidence=score / 100,
                model_name='RuleBasedFallback',
                is_anomaly=(score >= settings.UEBA_SETTINGS.get('HIGH_RISK_THRESHOLD', 70)),
            )
            output_ids.append(out.id)
        return output_ids

    for profile, score, is_anomaly in zip(profiles, final_scores, is_anomaly_flags):
        out = DetectionOutput.objects.create(
            daily_profile=profile,
            anomaly_score=round(score * 100, 2),
            confidence=min(score, 1.0),
            model_name=model_label,
            is_anomaly=is_anomaly,
        )
        output_ids.append(out.id)

    return output_ids


def run_rule_based(profile_ids: list = None):
    profiles = DailyProfile.objects.all()
    if profile_ids:
        profiles = profiles.filter(id__in=profile_ids)
    threshold = settings.UEBA_SETTINGS.get('HIGH_RISK_THRESHOLD', 70)
    output_ids = []
    for profile in profiles:
        score = rule_based_score(profile.features)
        out = DetectionOutput.objects.create(
            daily_profile=profile,
            anomaly_score=score,
            confidence=score / 100,
            model_name='RuleBasedFallback_v1',
            is_anomaly=(score >= threshold),
        )
        output_ids.append(out.id)
    return output_ids


def aggregate_risk(user_id: str = None, window_days: int = None):
    from .models import RiskAggregationResult
    from datetime import date, timedelta
    from django.utils import timezone
    from django.db.models import Avg, Max, Count

    if not window_days:
        window_days = settings.UEBA_SETTINGS.get('RISK_WINDOW_DAYS', 7)

    end_date   = timezone.now().date()
    start_date = end_date - timedelta(days=window_days)

    # Use scoring_config severity tiers if available
    scoring_cfg = load_scoring_config()
    severity_tiers = scoring_cfg.get('severity_tiers', {})
    critical_t = severity_tiers.get('CRITICAL', settings.UEBA_SETTINGS.get('CRITICAL_RISK_THRESHOLD', 85))
    high_t     = severity_tiers.get('HIGH', settings.UEBA_SETTINGS.get('HIGH_RISK_THRESHOLD', 70))
    medium_t   = severity_tiers.get('MEDIUM', settings.UEBA_SETTINGS.get('MEDIUM_RISK_THRESHOLD', 40))
    # scoring_config stores [0,1] fractions; convert to [0,100] to match stored risk_score scale
    if critical_t <= 1.0:
        critical_t *= 100
    if high_t <= 1.0:
        high_t *= 100
    if medium_t <= 1.0:
        medium_t *= 100

    profiles = DailyProfile.objects.filter(profile_date__range=[start_date, end_date])
    if user_id:
        profiles = profiles.filter(user_id=user_id)

    users = profiles.values_list('user_id', flat=True).distinct()
    created_ids = []

    for uid in users:
        outputs = DetectionOutput.objects.filter(
            daily_profile__user_id=uid,
            daily_profile__profile_date__range=[start_date, end_date],
            is_anomaly=True,
        )
        stats = outputs.aggregate(avg_score=Avg('anomaly_score'), peak_score=Max('anomaly_score'), count=Count('id'))

        avg   = stats['avg_score']  or 0
        peak  = stats['peak_score'] or 0
        count = stats['count']      or 0

        persistence_boost = min(count * 3, 20)
        risk_score = min(round((avg * 0.6 + peak * 0.4) + persistence_boost, 2), 100)

        if risk_score >= critical_t:
            severity = RiskAggregationResult.SEVERITY_CRITICAL
        elif risk_score >= high_t:
            severity = RiskAggregationResult.SEVERITY_HIGH
        elif risk_score >= medium_t:
            severity = RiskAggregationResult.SEVERITY_MEDIUM
        else:
            severity = RiskAggregationResult.SEVERITY_LOW

        result, _ = RiskAggregationResult.objects.update_or_create(
            user_id=uid,
            window_start=start_date,
            window_end=end_date,
            defaults={
                'risk_score': risk_score,
                'severity': severity,
                'anomaly_count': count,
                'peak_score': peak,
            }
        )
        created_ids.append(result.id)

    return created_ids
