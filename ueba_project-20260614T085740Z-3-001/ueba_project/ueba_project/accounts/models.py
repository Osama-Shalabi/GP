"""
accounts/models.py
Custom User model with UEBA roles: analyst, admin
Implements SEC-8, SEC-9, SEC-10 (authentication, RBAC, privilege escalation prevention)
"""
from django.contrib.auth.models import AbstractUser
from django.db import models


class UEBAUser(AbstractUser):
    """
    Extended user model supporting role-based access control (RBAC).
    Roles map directly to use cases in the SRS actor analysis.
    """
    ROLE_ANALYST = 'analyst'
    ROLE_ADMIN = 'admin'

    ROLE_CHOICES = [
        (ROLE_ANALYST, 'Security Analyst'),
        (ROLE_ADMIN,   'System Administrator'),
    ]

    role = models.CharField(
        max_length=20,
        choices=ROLE_CHOICES,
        default=ROLE_ANALYST,
        help_text="Determines system permissions (SEC-9)"
    )
    department = models.CharField(max_length=100, blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_login_ip = models.GenericIPAddressField(null=True, blank=True)

    class Meta:
        verbose_name = 'UEBA User'
        verbose_name_plural = 'UEBA Users'

    def __str__(self):
        return f"{self.username} ({self.get_role_display()})"

    @property
    def is_analyst(self):
        return self.role == self.ROLE_ANALYST

    @property
    def is_system_admin(self):
        return self.role == self.ROLE_ADMIN or self.is_superuser


class AuditLog(models.Model):
    """
    System audit trail for all user actions.
    Implements SEC-11, SEC-12 (accountability, non-repudiation).
    """
    ACTION_LOGIN       = 'login'
    ACTION_LOGOUT      = 'logout'
    ACTION_UPLOAD      = 'log_upload'
    ACTION_DETECTION   = 'run_detection'
    ACTION_VIEW_ALERT  = 'view_alert'
    ACTION_EXPORT      = 'export_alerts'
    ACTION_CONFIG      = 'change_config'
    ACTION_USER_MGMT   = 'user_management'

    ACTION_CHOICES = [
        (ACTION_LOGIN,      'Login'),
        (ACTION_LOGOUT,     'Logout'),
        (ACTION_UPLOAD,     'Log Upload'),
        (ACTION_DETECTION,  'Run Detection'),
        (ACTION_VIEW_ALERT, 'View Alert'),
        (ACTION_EXPORT,     'Export Alerts'),
        (ACTION_CONFIG,     'Change Configuration'),
        (ACTION_USER_MGMT,  'User Management'),
    ]

    user = models.ForeignKey(
        UEBAUser, on_delete=models.SET_NULL, null=True, related_name='audit_logs'
    )
    action = models.CharField(max_length=50, choices=ACTION_CHOICES)
    description = models.TextField(blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    extra_data = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ['-timestamp']
        verbose_name = 'Audit Log'

    def __str__(self):
        return f"{self.user} | {self.action} | {self.timestamp:%Y-%m-%d %H:%M}"
