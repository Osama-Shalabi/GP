"""logs/views.py — Log ingestion and management API"""
import os
import uuid
from django.conf import settings
from rest_framework import generics, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from accounts.models import AuditLog
from accounts.permissions import IsAdminOnly, IsAnalystOrAdmin
from .models import RawLogFile, NormalizedLogRecord
from .serializers import RawLogFileSerializer, LogUploadSerializer, NormalizedLogRecordSerializer
from .preprocessing import process_uploaded_file


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def upload_log(request):
    """
    POST /api/logs/upload/
    Accepts CSV file upload, saves raw file, runs validation + normalization.
    Implements UR-1, SR-1.1, SR-1.2, SR-1.3.
    """
    serializer = LogUploadSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)

    uploaded_file = serializer.validated_data['file']
    source_type = serializer.validated_data['source_type']

    # Save raw file to disk (traceability - SR-2.3)
    safe_name = f"{uuid.uuid4().hex}_{uploaded_file.name}"
    save_path = os.path.join(settings.RAW_LOGS_DIR, safe_name)
    os.makedirs(settings.RAW_LOGS_DIR, exist_ok=True)

    with open(save_path, 'wb') as dest:
        for chunk in uploaded_file.chunks():
            dest.write(chunk)

    raw_log = RawLogFile.objects.create(
        filename=uploaded_file.name,
        source_type=source_type,
        uploaded_by=request.user,
        path=safe_name,
        file_size_kb=round(uploaded_file.size / 1024, 2),
    )

    # Run preprocessing synchronously (can be offloaded to Celery in production)
    success, errors = process_uploaded_file(raw_log.id)

    # Audit trail (SEC-11)
    AuditLog.objects.create(
        user=request.user,
        action=AuditLog.ACTION_UPLOAD,
        description=f"Uploaded {uploaded_file.name} ({source_type}). Success={success}",
        ip_address=request.META.get('REMOTE_ADDR'),
        extra_data={'raw_log_id': raw_log.id, 'errors': errors}
    )

    resp_data = RawLogFileSerializer(raw_log).data
    resp_status = status.HTTP_201_CREATED if success else status.HTTP_400_BAD_REQUEST
    if not success:
        resp_data['errors'] = errors
    return Response(resp_data, status=resp_status)


class RawLogFileListView(generics.ListAPIView):
    """GET /api/logs/ — Upload history"""
    serializer_class = RawLogFileSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        qs = RawLogFile.objects.select_related('uploaded_by')
        source = self.request.query_params.get('source_type')
        status_filter = self.request.query_params.get('status')
        if source:
            qs = qs.filter(source_type=source)
        if status_filter:
            qs = qs.filter(status=status_filter)
        return qs


class RawLogFileDetailView(generics.RetrieveDestroyAPIView):
    """GET/DELETE /api/logs/<id>/"""
    queryset = RawLogFile.objects.all()
    serializer_class = RawLogFileSerializer
    permission_classes = [IsAuthenticated]


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def normalized_records(request):
    """GET /api/logs/normalized/?user_id=&source_type="""
    qs = NormalizedLogRecord.objects.all()
    user_id = request.query_params.get('user_id')
    source = request.query_params.get('source_type')
    if user_id:
        qs = qs.filter(user_id=user_id)
    if source:
        qs = qs.filter(source_type=source)
    qs = qs[:500]  # Safety limit
    return Response(NormalizedLogRecordSerializer(qs, many=True).data)
