from django.urls import path
from . import views

urlpatterns = [
    path('health/', views.health_check,  name='health'),
    path('stats/',  views.system_stats,  name='stats'),
    path('config/', views.system_config, name='config'),
]
