"""alerts/serializers.py"""
from rest_framework import serializers
from .models import AlertRecord, MitreTechnique, AlertMitreMap


class MitreTechniqueSerializer(serializers.ModelSerializer):
    class Meta:
        model = MitreTechnique
        fields = ['id', 'mitre_id', 'tactic', 'technique_id', 'technique_name', 'description', 'url']


class AlertMitreMapSerializer(serializers.ModelSerializer):
    technique = MitreTechniqueSerializer(read_only=True)

    class Meta:
        model = AlertMitreMap
        fields = ['technique', 'note']


class AlertListSerializer(serializers.ModelSerializer):
    """Compact view for alert table (dashboard list)."""
    anomaly_score = serializers.FloatField(read_only=True)
    risk_score = serializers.FloatField(source='risk_result.risk_score', read_only=True)

    class Meta:
        model = AlertRecord
        fields = [
            'id', 'user_id', 'severity', 'anomaly_score', 'risk_score',
            'confidence', 'status', 'alert_date', 'created_at',
            'forwarded_to_siem'
        ]


class AlertDetailSerializer(serializers.ModelSerializer):
    """Full detail view including explanation and MITRE mappings."""
    mitre_mappings = AlertMitreMapSerializer(
        source='alertmitremap_set', many=True, read_only=True
    )
    risk_score = serializers.FloatField(source='risk_result.risk_score', read_only=True)
    window_start = serializers.DateField(source='risk_result.window_start', read_only=True)
    window_end = serializers.DateField(source='risk_result.window_end', read_only=True)
    anomaly_count = serializers.IntegerField(source='risk_result.anomaly_count', read_only=True)

    class Meta:
        model = AlertRecord
        fields = [
            'id', 'user_id', 'severity', 'risk_score', 'confidence',
            'window_start', 'window_end', 'anomaly_count',
            'explanation', 'status', 'analyst_notes',
            'alert_date', 'created_at', 'updated_at',
            'mitre_mappings', 'forwarded_to_siem', 'siem_forwarded_at',
        ]


class AlertUpdateSerializer(serializers.ModelSerializer):
    """Allows analyst to update status and notes."""
    class Meta:
        model = AlertRecord
        fields = ['status', 'analyst_notes']
