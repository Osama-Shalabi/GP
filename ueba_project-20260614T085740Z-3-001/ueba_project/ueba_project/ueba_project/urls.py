"""
UEBA System - Root URL Configuration
"""
from django.contrib import admin
from django.urls import path, include

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/auth/', include('accounts.urls')),
    path('api/logs/', include('logs.urls')),
    path('api/detection/', include('detection.urls')),
    path('api/alerts/', include('alerts.urls')),
    path('api/', include('core.urls')),
]
