"""
logs/models.py
Implements: RAW_LOG_FILE, NORMALIZED_LOG_RECORD from ER diagram
Covers: SR-1.1 to SR-1.3, SR-2.1 to SR-2.3
"""
from django.db import models
from django.conf import settings
import os


class RawLogFile(models.Model):
    """
    Stores originally uploaded log files.
    Implements SR-1.3 (central repository), SEC-5 (log integrity).
    Maps to RAW_LOG_FILE in ER diagram.
    """
    SOURCE_LOGON    = 'logon'
    SOURCE_FILE     = 'file'
    SOURCE_EMAIL    = 'email'
    SOURCE_WEB      = 'web'
    SOURCE_DEVICE   = 'device'

    SOURCE_CHOICES = [
        (SOURCE_LOGON,  'Logon Activity'),
        (SOURCE_FILE,   'File Access'),
        (SOURCE_EMAIL,  'Email Activity'),
        (SOURCE_WEB,    'Web Browsing'),
        (SOURCE_DEVICE, 'Removable Device'),
    ]

    STATUS_PENDING    = 'pending'
    STATUS_VALID      = 'valid'
    STATUS_PROCESSING = 'processing'
    STATUS_COMPLETE   = 'complete'
    STATUS_ERROR      = 'error'

    STATUS_CHOICES = [
        (STATUS_PENDING,    'Pending Validation'),
        (STATUS_VALID,      'Validated'),
        (STATUS_PROCESSING, 'Processing'),
        (STATUS_COMPLETE,   'Complete'),
        (STATUS_ERROR,      'Error'),
    ]

    filename = models.CharField(max_length=255)
    source_type = models.CharField(max_length=20, choices=SOURCE_CHOICES)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name='uploaded_logs'
    )
    upload_time = models.DateTimeField(auto_now_add=True)
    path = models.CharField(max_length=500)
    file_size_kb = models.FloatField(default=0)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_PENDING)
    validation_errors = models.JSONField(default=list, blank=True)
    row_count = models.IntegerField(default=0)
    notes = models.TextField(blank=True)

    class Meta:
        ordering = ['-upload_time']
        verbose_name = 'Raw Log File'

    def __str__(self):
        return f"{self.filename} ({self.source_type}) - {self.status}"

    def get_absolute_path(self):
        return os.path.join(settings.RAW_LOGS_DIR, self.path)


class NormalizedLogRecord(models.Model):
    """
    Normalized and validated log entries ready for feature extraction.
    Maps to NORMALIZED_LOG_RECORD in ER diagram.
    Implements SR-2.1 (preprocessing), SR-2.2 (aggregation).
    """
    raw_log_file = models.ForeignKey(
        RawLogFile, on_delete=models.CASCADE, related_name='normalized_records'
    )
    # Pseudonymized user identifier (SEC-4)
    user_id = models.CharField(max_length=100, db_index=True)
    event_time = models.DateTimeField(db_index=True)
    source_type = models.CharField(max_length=20)
    # Flexible metadata store (activity, IP, file path, URL, etc.)
    metadata = models.JSONField(default=dict)

    class Meta:
        ordering = ['event_time']
        verbose_name = 'Normalized Log Record'
        indexes = [
            models.Index(fields=['user_id', 'event_time']),
            models.Index(fields=['source_type', 'event_time']),
        ]

    def __str__(self):
        return f"{self.user_id} | {self.source_type} | {self.event_time:%Y-%m-%d %H:%M}"
