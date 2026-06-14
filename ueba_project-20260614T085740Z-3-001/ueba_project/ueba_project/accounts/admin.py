from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import UEBAUser, AuditLog

@admin.register(UEBAUser)
class UEBAUserAdmin(UserAdmin):
    list_display = ['username', 'email', 'role', 'department', 'is_active']
    list_filter = ['role', 'is_active']
    fieldsets = UserAdmin.fieldsets + (
        ('UEBA Info', {'fields': ('role', 'department', 'last_login_ip')}),
    )

@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ['user', 'action', 'timestamp', 'ip_address']
    list_filter = ['action']
    readonly_fields = ['user', 'action', 'description', 'timestamp', 'ip_address', 'extra_data']
