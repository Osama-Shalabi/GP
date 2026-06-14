from django.contrib import admin
from .models import DailyProfile, DetectionOutput, RiskAggregationResult, ModelArtifact

@admin.register(DailyProfile)
class DailyProfileAdmin(admin.ModelAdmin):
    list_display = ['user_id', 'profile_date']

@admin.register(DetectionOutput)
class DetectionOutputAdmin(admin.ModelAdmin):
    list_display = ['daily_profile', 'anomaly_score', 'is_anomaly', 'model_name']
    list_filter = ['is_anomaly']

@admin.register(RiskAggregationResult)
class RiskAggregationAdmin(admin.ModelAdmin):
    list_display = ['user_id', 'risk_score', 'severity', 'window_start', 'window_end']
    list_filter = ['severity']

@admin.register(ModelArtifact)
class ModelArtifactAdmin(admin.ModelAdmin):
    list_display = ['name', 'version', 'artifact_type', 'is_active']
