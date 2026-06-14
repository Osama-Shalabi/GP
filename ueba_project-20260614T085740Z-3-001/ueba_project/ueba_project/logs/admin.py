from django.contrib import admin
from .models import RawLogFile, NormalizedLogRecord

@admin.register(RawLogFile)
class RawLogFileAdmin(admin.ModelAdmin):
    list_display = ['filename', 'source_type', 'uploaded_by', 'upload_time', 'status', 'row_count']
    list_filter = ['source_type', 'status']

@admin.register(NormalizedLogRecord)
class NormalizedLogRecordAdmin(admin.ModelAdmin):
    list_display = ['user_id', 'source_type', 'event_time']
    list_filter = ['source_type']
