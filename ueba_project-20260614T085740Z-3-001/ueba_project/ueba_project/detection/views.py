from rest_framework import generics, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from django.conf import settings

from accounts.models import AuditLog
from accounts.permissions import IsAdminOnly
from .models import DailyProfile, DetectionOutput, RiskAggregationResult, ModelArtifact
from .serializers import (
    DailyProfileSerializer, DetectionOutputSerializer,
    RiskAggregationSerializer, ModelArtifactSerializer, RunDetectionSerializer
)
from .feature_extraction import build_daily_profiles
from .anomaly_detection import (
    run_ensemble, run_isolation_forest, run_lof, run_rule_based, aggregate_risk
)


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def run_detection(request):
    """
    POST /api/detection/run/
    Body:
      {
        "model": "ensemble"           ← ensemble | isolation_forest | lof | rule_based
        "start_date": "2024-01-01",   ← optional
        "end_date":   "2024-01-31",   ← optional
        "user_id":    "U001"          ← optional, omit for all users
      }
    """
    serializer = RunDetectionSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data

    try:
        # Step 1: Feature extraction
        profile_ids = build_daily_profiles(
            start_date=data.get('start_date'),
            end_date=data.get('end_date'),
        )

        # Step 2: Detection — pick model
        model_choice = data.get('model', 'ensemble')
        if model_choice == 'ensemble':
            output_ids = run_ensemble(profile_ids)
        elif model_choice == 'isolation_forest':
            output_ids = run_isolation_forest(profile_ids)
        elif model_choice == 'lof':
            output_ids = run_lof(profile_ids)
        else:
            output_ids = run_rule_based(profile_ids)

        # Step 3: Risk aggregation
        risk_ids = aggregate_risk(user_id=data.get('user_id'))

        # Step 4: Alert generation
        from alerts.alert_generator import generate_alerts_from_risk
        alert_ids = generate_alerts_from_risk(risk_ids)

        AuditLog.objects.create(
            user=request.user,
            action=AuditLog.ACTION_DETECTION,
            description=f"Detection run [{model_choice}]: {len(profile_ids)} profiles, {len(alert_ids)} alerts",
            ip_address=request.META.get('REMOTE_ADDR'),
            extra_data={'model': model_choice, 'profiles': len(profile_ids), 'alerts': len(alert_ids)}
        )

        return Response({
            'status': 'complete',
            'model_used': model_choice,
            'profiles_built': len(profile_ids),
            'detections_run': len(output_ids),
            'risk_results': len(risk_ids),
            'alerts_generated': len(alert_ids),
        })

    except Exception as e:
        return Response({'status': 'error', 'detail': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


class DailyProfileListView(generics.ListAPIView):
    serializer_class = DailyProfileSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        qs = DailyProfile.objects.all()
        user_id = self.request.query_params.get('user_id')
        if user_id:
            qs = qs.filter(user_id=user_id)
        return qs


class DetectionOutputListView(generics.ListAPIView):
    serializer_class = DetectionOutputSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        qs = DetectionOutput.objects.select_related('daily_profile').all()
        if self.request.query_params.get('anomaly_only') == 'true':
            qs = qs.filter(is_anomaly=True)
        user_id = self.request.query_params.get('user_id')
        if user_id:
            qs = qs.filter(daily_profile__user_id=user_id)
        return qs


class RiskListView(generics.ListAPIView):
    serializer_class = RiskAggregationSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        qs = RiskAggregationResult.objects.all()
        severity = self.request.query_params.get('severity')
        if severity:
            qs = qs.filter(severity=severity)
        user_id = self.request.query_params.get('user_id')
        if user_id:
            qs = qs.filter(user_id=user_id)
        return qs


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def model_status(request):
    """GET /api/detection/models/status/ — check which model files are present"""
    import os
    model_dir = settings.MODEL_STORE_DIR
    files = {
        'isolation_forest_v2.joblib': os.path.exists(os.path.join(model_dir, 'isolation_forest_v2.joblib')),
        'lof_model.joblib':           os.path.exists(os.path.join(model_dir, 'lof_model.joblib')),
        'feature_scaler_v2.joblib':   os.path.exists(os.path.join(model_dir, 'feature_scaler_v2.joblib')),
        'ml_features_v2.json':        os.path.exists(os.path.join(model_dir, 'ml_features_v2.json')),
        'model_metadata.json':        os.path.exists(os.path.join(model_dir, 'model_metadata.json')),
        'scoring_config.json':        os.path.exists(os.path.join(model_dir, 'scoring_config.json')),
        'mitre_mapping.json':         os.path.exists(os.path.join(model_dir, 'mitre_mapping.json')),
    }
    all_ready = files['isolation_forest_v2.joblib'] and files['feature_scaler_v2.joblib']
    return Response({
        'files': files,
        'ensemble_ready': all_ready and files['lof_model.joblib'],
        'isolation_forest_ready': all_ready,
        'lof_ready': files['lof_model.joblib'] and files['feature_scaler_v2.joblib'],
        'models_dir': str(model_dir),
    })


class ModelArtifactListView(generics.ListAPIView):
    serializer_class = ModelArtifactSerializer
    permission_classes = [IsAuthenticated]
    queryset = ModelArtifact.objects.filter(is_active=True)
