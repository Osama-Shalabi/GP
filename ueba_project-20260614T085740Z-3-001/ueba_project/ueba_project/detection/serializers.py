from rest_framework import serializers
from .models import DailyProfile, DetectionOutput, RiskAggregationResult, ModelArtifact


class DailyProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = DailyProfile
        fields = ['id', 'user_id', 'profile_date', 'features', 'created_at']


class DetectionOutputSerializer(serializers.ModelSerializer):
    user_id = serializers.CharField(source='daily_profile.user_id', read_only=True)
    profile_date = serializers.DateField(source='daily_profile.profile_date', read_only=True)

    class Meta:
        model = DetectionOutput
        fields = ['id', 'user_id', 'profile_date', 'anomaly_score', 'confidence',
                  'model_name', 'is_anomaly', 'created_at']


class RiskAggregationSerializer(serializers.ModelSerializer):
    class Meta:
        model = RiskAggregationResult
        fields = ['id', 'user_id', 'window_start', 'window_end', 'risk_score',
                  'severity', 'anomaly_count', 'peak_score', 'created_at']


class ModelArtifactSerializer(serializers.ModelSerializer):
    class Meta:
        model = ModelArtifact
        fields = ['id', 'name', 'version', 'artifact_type', 'description', 'is_active', 'created_at']


class RunDetectionSerializer(serializers.Serializer):
    start_date = serializers.DateField(required=False)
    end_date   = serializers.DateField(required=False)
    user_id    = serializers.CharField(required=False)
    model = serializers.ChoiceField(
        choices=['ensemble', 'isolation_forest', 'lof', 'rule_based'],
        default='ensemble',
        help_text=(
            "ensemble = IF + LOF combined (best accuracy, uses your pre-trained files), "
            "isolation_forest = only isolation_forest_v2.joblib, "
            "lof = only lof_model.joblib, "
            "rule_based = no ML (fallback)"
        )
    )
