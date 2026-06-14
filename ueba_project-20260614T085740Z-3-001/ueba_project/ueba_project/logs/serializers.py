"""logs/serializers.py"""
from rest_framework import serializers
from .models import RawLogFile, NormalizedLogRecord


class RawLogFileSerializer(serializers.ModelSerializer):
    uploaded_by_name = serializers.CharField(source='uploaded_by.username', read_only=True)

    class Meta:
        model = RawLogFile
        fields = [
            'id', 'filename', 'source_type', 'uploaded_by_name',
            'upload_time', 'file_size_kb', 'status', 'row_count',
            'validation_errors', 'notes'
        ]
        read_only_fields = ['id', 'upload_time', 'status', 'row_count', 'validation_errors']


class LogUploadSerializer(serializers.Serializer):
    """Handles CSV file upload + source type selection (SR-1.1, SR-1.2)"""
    file = serializers.FileField()
    source_type = serializers.ChoiceField(choices=RawLogFile.SOURCE_CHOICES)

    def validate_file(self, value):
        if not value.name.endswith('.csv'):
            raise serializers.ValidationError("Only CSV files are accepted.")
        max_size = 100 * 1024 * 1024  # 100 MB (SR from UEBA_SETTINGS)
        if value.size > max_size:
            raise serializers.ValidationError("File exceeds 100MB limit.")
        return value


class NormalizedLogRecordSerializer(serializers.ModelSerializer):
    class Meta:
        model = NormalizedLogRecord
        fields = ['id', 'raw_log_file', 'user_id', 'event_time', 'source_type', 'metadata']
