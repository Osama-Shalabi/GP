"""accounts/permissions.py — Custom RBAC permission classes"""
from rest_framework.permissions import BasePermission


class IsAnalystOrAdmin(BasePermission):
    """Any authenticated UEBA user."""
    def has_permission(self, request, view):
        return request.user and request.user.is_authenticated


class IsAdminOnly(BasePermission):
    """Only system administrators. Prevents privilege escalation (SEC-10)."""
    def has_permission(self, request, view):
        return (
            request.user
            and request.user.is_authenticated
            and request.user.is_system_admin
        )
