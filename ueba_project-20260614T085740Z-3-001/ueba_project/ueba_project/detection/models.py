"""
detection/models.py
Implements: DAILY_PROFILE, DETECTION_OUTPUT, RISK_AGGREGATION_RESULT, MODEL_ARTIFACT
Maps directly to ER diagram entities.
Covers: SR-2.3, SR-3.1–3.3, SR-4.1–4.3
"""
from django.db import models
from django.conf import settings


class ModelArtifact(models.Model):
    """
    Stores ML model metadata and file path.
    Maps to MODEL_ARTIFACT in ER diagram.
    Loaded at runtime (standalone, not coupled to outputs).
    """
    ARTIFACT_ISOLATION_FOREST = 'isolation_forest'
    ARTIFACT_LOF              = 'local_outlier_factor'
    ARTIFACT_SCALER           = 'scaler'
    ARTIFACT_ENCODER          = 'encoder'

    ARTIFACT_CHOICES = [
        (ARTIFACT_ISOLATION_FOREST, 'Isolation Forest'),
        (ARTIFACT_LOF,              'Local Outlier Factor'),
        (ARTIFACT_SCALER,           'Standard Scaler'),
        (ARTIFACT_ENCODER,          'Label Encoder'),
    ]

    name = models.CharField(max_length=100, unique=True)
    version = models.CharField(max_length=20, default='1.0')
    artifact_type = models.CharField(max_length=30, choices=ARTIFACT_CHOICES)
    path = models.CharField(max_length=500, help_text="Relative path in MODEL_STORE_DIR")
    description = models.TextField(blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Model Artifact'

    def __str__(self):
        return f"{self.name} v{self.version} ({self.artifact_type})"


class DailyProfile(models.Model):
    """
    Aggregated behavioral features per user per day.
    Maps to DAILY_PROFILE in ER diagram.
    Implements UR-2, SR-2.2, SR-2.3.
    """
    user_id = models.CharField(max_length=100, db_index=True)
    profile_date = models.DateField(db_index=True)
    # JSON with all extracted behavioral features
    features = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [('user_id', 'profile_date')]
        ordering = ['-profile_date']
        verbose_name = 'Daily Profile'

    def __str__(self):
        return f"{self.user_id} | {self.profile_date}"


class DetectionOutput(models.Model):
    """
    Anomaly score for a specific daily profile.
    Maps to DETECTION_OUTPUT in ER diagram.
    Implements SR-3.1, SR-3.2.
    """
    daily_profile = models.ForeignKey(
        DailyProfile, on_delete=models.CASCADE, related_name='detection_outputs'
    )
    anomaly_score = models.FloatField(help_text="0–100, higher = more anomalous")
    confidence = models.FloatField(default=0.0, help_text="Model confidence 0–1")
    model_name = models.CharField(max_length=100)
    is_anomaly = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Detection Output'

    def __str__(self):
        return f"{self.daily_profile.user_id} | score={self.anomaly_score:.1f} | {self.daily_profile.profile_date}"


class RiskAggregationResult(models.Model):
    """
    Cumulative risk score for a user over a time window.
    Maps to RISK_AGGREGATION_RESULT in ER diagram.
    Implements SR-4.1, SR-4.2, SR-4.3.
    Differentiates sustained insider activity from isolated events.
    """
    SEVERITY_CRITICAL = 'critical'
    SEVERITY_HIGH     = 'high'
    SEVERITY_MEDIUM   = 'medium'
    SEVERITY_LOW      = 'low'

    SEVERITY_CHOICES = [
        (SEVERITY_CRITICAL, 'Critical'),
        (SEVERITY_HIGH,     'High'),
        (SEVERITY_MEDIUM,   'Medium'),
        (SEVERITY_LOW,      'Low'),
    ]

    user_id = models.CharField(max_length=100, db_index=True)
    window_start = models.DateField()
    window_end = models.DateField()
    risk_score = models.FloatField(help_text="Aggregated 0–100")
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default=SEVERITY_LOW)
    anomaly_count = models.IntegerField(default=0)
    peak_score = models.FloatField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-risk_score', '-created_at']
        verbose_name = 'Risk Aggregation Result'

    def __str__(self):
        return f"{self.user_id} | risk={self.risk_score:.1f} ({self.severity}) | {self.window_start}→{self.window_end}"
