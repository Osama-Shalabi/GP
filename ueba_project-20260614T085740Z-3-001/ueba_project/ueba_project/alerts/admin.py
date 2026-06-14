from django.contrib import admin
from .models import AlertRecord, MitreTechnique, AlertMitreMap

@admin.register(AlertRecord)
class AlertRecordAdmin(admin.ModelAdmin):
    list_display = ['id', 'user_id', 'severity', 'status', 'alert_date', 'forwarded_to_siem']
    list_filter = ['severity', 'status']

@admin.register(MitreTechnique)
class MitreTechniqueAdmin(admin.ModelAdmin):
    list_display = ['technique_id', 'technique_name', 'tactic']

@admin.register(AlertMitreMap)
class AlertMitreMapAdmin(admin.ModelAdmin):
    list_display = ['alert', 'technique', 'note']
