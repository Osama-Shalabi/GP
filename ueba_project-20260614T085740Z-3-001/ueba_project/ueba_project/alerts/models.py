"""
alerts/models.py
Implements: ALERT_RECORD, MITRE_TECHNIQUE, ALERT_MITRE_MAP from ER diagram.
Covers: SR-5.1–5.3, SR-6.1–6.3, SR-7.1–7.3.
"""
from django.db import models


class MitreTechnique(models.Model):
    """
    MITRE ATT&CK knowledge base.
    Maps to MITRE_TECHNIQUE in ER diagram. Implements SR-6.3.
    """
    mitre_id = models.CharField(max_length=20, unique=True, help_text="e.g. T1078")
    tactic = models.CharField(max_length=100, help_text="e.g. Initial Access")
    technique_id = models.CharField(max_length=20, help_text="e.g. T1078")
    technique_name = models.CharField(max_length=200, help_text="e.g. Valid Accounts")
    description = models.TextField(blank=True)
    url = models.URLField(blank=True)

    class Meta:
        ordering = ['tactic', 'technique_id']
        verbose_name = 'MITRE ATT&CK Technique'

    def __str__(self):
        return f"{self.technique_id} - {self.technique_name} [{self.tactic}]"


class AlertRecord(models.Model):
    """
    Generated alert with explanation and risk context.
    Maps to ALERT_RECORD in ER diagram.
    Implements SR-5.1, SR-5.2, SR-5.3, UR-5, UR-6.
    """
    STATUS_OPEN         = 'open'
    STATUS_INVESTIGATING = 'investigating'
    STATUS_RESOLVED     = 'resolved'
    STATUS_FALSE_POS    = 'false_positive'

    STATUS_CHOICES = [
        (STATUS_OPEN,         'Open'),
        (STATUS_INVESTIGATING, 'Investigating'),
        (STATUS_RESOLVED,     'Resolved'),
        (STATUS_FALSE_POS,    'False Positive'),
    ]

    risk_result = models.ForeignKey(
        'detection.RiskAggregationResult',
        on_delete=models.CASCADE,
        related_name='alerts'
    )
    user_id = models.CharField(max_length=100, db_index=True)
    alert_date = models.DateField(auto_now_add=True)
    severity = models.CharField(max_length=20)
    confidence = models.FloatField(default=0.0)
    # JSON explanation: contributing features + values (SR-5.1, SR-5.2)
    explanation = models.JSONField(default=dict)
    status = models.CharField(max_length=25, choices=STATUS_CHOICES, default=STATUS_OPEN)
    mitre_techniques = models.ManyToManyField(
        MitreTechnique, through='AlertMitreMap', blank=True
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    analyst_notes = models.TextField(blank=True)
    # SIEM forwarding tracking
    forwarded_to_siem = models.BooleanField(default=False)
    siem_forwarded_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Alert Record'

    def __str__(self):
        return f"ALT-{self.id:04d} | {self.user_id} | {self.severity} | {self.status}"

    @property
    def anomaly_score(self):
        return self.risk_result.risk_score


class AlertMitreMap(models.Model):
    """
    Junction table for Alert ↔ MITRE ATT&CK many-to-many.
    Maps to ALERT_MITRE_MAP in ER diagram.
    """
    alert = models.ForeignKey(AlertRecord, on_delete=models.CASCADE)
    technique = models.ForeignKey(MitreTechnique, on_delete=models.CASCADE)
    note = models.CharField(max_length=300, blank=True)

    class Meta:
        unique_together = [('alert', 'technique')]
        verbose_name = 'Alert MITRE Mapping'

    def __str__(self):
        return f"ALT-{self.alert_id} → {self.technique.technique_id}"
