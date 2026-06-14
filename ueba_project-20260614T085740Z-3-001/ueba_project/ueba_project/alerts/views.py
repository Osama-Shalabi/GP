"""alerts/views.py — Alert management API"""
import csv
import json
import io
from django.http import HttpResponse
from django.utils import timezone
from rest_framework import generics, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from accounts.models import AuditLog
from accounts.permissions import IsAnalystOrAdmin
from .models import AlertRecord, MitreTechnique
from .serializers import (
    AlertListSerializer, AlertDetailSerializer,
    AlertUpdateSerializer, MitreTechniqueSerializer
)
from .mitre_mapping import seed_mitre_techniques


class AlertListView(generics.ListAPIView):
    """
    GET /api/alerts/
    Implements UR-7, SR-7.2, SR-7.3 (dashboard, filters, SEC-1 access control).
    Supports filtering: severity, status, user_id, date_from, date_to.
    """
    serializer_class = AlertListSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        qs = AlertRecord.objects.select_related('risk_result').all()
        params = self.request.query_params

        severity = params.get('severity')
        status_filter = params.get('status')
        user_id = params.get('user_id')
        date_from = params.get('date_from')
        date_to = params.get('date_to')

        if severity:
            qs = qs.filter(severity=severity)
        if status_filter:
            qs = qs.filter(status=status_filter)
        if user_id:
            qs = qs.filter(user_id=user_id)
        if date_from:
            qs = qs.filter(alert_date__gte=date_from)
        if date_to:
            qs = qs.filter(alert_date__lte=date_to)

        return qs


class AlertDetailView(generics.RetrieveUpdateAPIView):
    """
    GET /api/alerts/<id>/ — Full alert detail with MITRE mappings + explanation.
    PATCH /api/alerts/<id>/ — Analyst updates status/notes.
    Implements UR-5, UR-6, SR-5.2.
    """
    queryset = AlertRecord.objects.select_related('risk_result').prefetch_related(
        'alertmitremap_set__technique'
    )
    permission_classes = [IsAuthenticated]

    def get_serializer_class(self):
        if self.request.method in ('PATCH', 'PUT'):
            return AlertUpdateSerializer
        return AlertDetailSerializer

    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        # Audit: analyst viewed alert (SEC-11)
        AuditLog.objects.create(
            user=request.user,
            action=AuditLog.ACTION_VIEW_ALERT,
            description=f"Viewed ALT-{instance.id}",
            ip_address=request.META.get('REMOTE_ADDR'),
        )
        serializer = self.get_serializer(instance)
        return Response(serializer.data)

    def update(self, request, *args, **kwargs):
        kwargs['partial'] = True
        return super().update(request, *args, **kwargs)


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def alert_summary(request):
    """
    GET /api/alerts/summary/
    Dashboard summary panel: totals by severity + status.
    """
    total = AlertRecord.objects.count()
    by_severity = {
        'critical': AlertRecord.objects.filter(severity='critical').count(),
        'high':     AlertRecord.objects.filter(severity='high').count(),
        'medium':   AlertRecord.objects.filter(severity='medium').count(),
        'low':      AlertRecord.objects.filter(severity='low').count(),
    }
    by_status = {
        'open':          AlertRecord.objects.filter(status='open').count(),
        'investigating': AlertRecord.objects.filter(status='investigating').count(),
        'resolved':      AlertRecord.objects.filter(status='resolved').count(),
        'false_positive': AlertRecord.objects.filter(status='false_positive').count(),
    }
    # Top affected users
    from django.db.models import Count
    top_users = (
        AlertRecord.objects
        .values('user_id')
        .annotate(count=Count('id'))
        .order_by('-count')[:5]
    )
    return Response({
        'total_alerts': total,
        'by_severity': by_severity,
        'by_status': by_status,
        'top_affected_users': list(top_users),
        'high_risk_alerts': by_severity['critical'] + by_severity['high'],
    })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def export_alerts(request):
    """
    GET /api/alerts/export/?export_format=csv|json
    Implements SR-7.3, SEC-2 (investigation data), Audit SEC-11.
    """
    fmt = request.query_params.get('export_format', 'csv').lower()
    qs = AlertRecord.objects.select_related('risk_result').prefetch_related(
        'alertmitremap_set__technique'
    )

    AuditLog.objects.create(
        user=request.user,
        action=AuditLog.ACTION_EXPORT,
        description=f"Exported alerts as {fmt.upper()}",
        ip_address=request.META.get('REMOTE_ADDR'),
    )

    if fmt == 'json':
        data = AlertDetailSerializer(qs, many=True).data
        response = HttpResponse(
            json.dumps(list(data), indent=2, default=str),
            content_type='application/json'
        )
        response['Content-Disposition'] = f'attachment; filename="alerts_{timezone.now().date()}.json"'
        return response

    # CSV export
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        'Alert ID', 'User ID', 'Severity', 'Risk Score', 'Confidence',
        'Status', 'Alert Date', 'Top Concern', 'MITRE Techniques', 'SIEM Forwarded'
    ])
    for alert in qs:
        techniques = '; '.join([
            m.technique.technique_id for m in alert.alertmitremap_set.select_related('technique').all()
        ])
        writer.writerow([
            f"ALT-{alert.id:04d}",
            alert.user_id,
            alert.severity,
            round(alert.risk_result.risk_score, 2),
            round(alert.confidence, 2),
            alert.status,
            alert.alert_date,
            alert.explanation.get('top_concern', ''),
            techniques,
            'Yes' if alert.forwarded_to_siem else 'No',
        ])
    response = HttpResponse(output.getvalue(), content_type='text/csv')
    response['Content-Disposition'] = f'attachment; filename="alerts_{timezone.now().date()}.csv"'
    return response


class MitreTechniqueListView(generics.ListAPIView):
    """GET /api/alerts/mitre/ — ATT&CK knowledge base"""
    queryset = MitreTechnique.objects.all()
    serializer_class = MitreTechniqueSerializer
    permission_classes = [IsAuthenticated]


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def seed_mitre(request):
    """POST /api/alerts/mitre/seed/ — Populates ATT&CK technique database"""
    count = seed_mitre_techniques()
    return Response({'seeded': count, 'message': f"Seeded {count} new MITRE ATT&CK techniques."})
