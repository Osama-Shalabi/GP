"""core/views.py — System health, configuration, and admin API"""
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework.response import Response
from django.conf import settings
from accounts.permissions import IsAdminOnly


@api_view(['GET'])
@permission_classes([AllowAny])
def health_check(request):
    """GET /api/health/ — System health endpoint"""
    return Response({
        'status': 'healthy',
        'system': 'UEBA Insider Threat Detection',
        'version': '1.0',
        'university': 'Birzeit University',
        'course': 'CSEC4200',
    })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def system_stats(request):
    """GET /api/stats/ — Dashboard summary statistics"""
    from logs.models import RawLogFile, NormalizedLogRecord
    from detection.models import DailyProfile, DetectionOutput, RiskAggregationResult
    from alerts.models import AlertRecord

    return Response({
        'logs': {
            'raw_files': RawLogFile.objects.count(),
            'normalized_records': NormalizedLogRecord.objects.count(),
        },
        'detection': {
            'daily_profiles': DailyProfile.objects.count(),
            'detection_outputs': DetectionOutput.objects.count(),
            'risk_results': RiskAggregationResult.objects.count(),
            'anomalies_detected': DetectionOutput.objects.filter(is_anomaly=True).count(),
        },
        'alerts': {
            'total': AlertRecord.objects.count(),
            'open': AlertRecord.objects.filter(status='open').count(),
            'critical': AlertRecord.objects.filter(severity='critical').count(),
            'forwarded_to_siem': AlertRecord.objects.filter(forwarded_to_siem=True).count(),
        },
    })


@api_view(['GET', 'PATCH'])
@permission_classes([IsAdminOnly])
def system_config(request):
    """
    GET/PATCH /api/config/ — View and update UEBA detection parameters.
    Implements UR-8, SR-8.2.
    """
    if request.method == 'GET':
        return Response({
            'ueba_settings': settings.UEBA_SETTINGS,
            'siem_enabled': settings.SIEM_SETTINGS.get('ENABLED', False),
            'debug': settings.DEBUG,
        })
    # PATCH: update in-memory settings (persistent config update requires settings file change)
    data = request.data
    for key in ['CRITICAL_RISK_THRESHOLD', 'HIGH_RISK_THRESHOLD', 'MEDIUM_RISK_THRESHOLD',
                'RISK_WINDOW_DAYS', 'ANOMALY_SCORE_CONTAMINATION']:
        if key in data:
            settings.UEBA_SETTINGS[key] = data[key]

    from accounts.models import AuditLog
    AuditLog.objects.create(
        user=request.user,
        action=AuditLog.ACTION_CONFIG,
        description=f"Updated detection parameters: {list(data.keys())}",
        ip_address=request.META.get('REMOTE_ADDR'),
        extra_data=data,
    )
    return Response({'updated': True, 'ueba_settings': settings.UEBA_SETTINGS})
