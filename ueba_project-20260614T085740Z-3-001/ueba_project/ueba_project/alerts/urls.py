from django.urls import path
from . import views

urlpatterns = [
    path('',            views.AlertListView.as_view(),   name='alert-list'),
    path('<int:pk>/',   views.AlertDetailView.as_view(), name='alert-detail'),
    path('summary/',    views.alert_summary,             name='alert-summary'),
    path('export/',     views.export_alerts,             name='alert-export'),
    path('mitre/',      views.MitreTechniqueListView.as_view(), name='mitre-list'),
    path('mitre/seed/', views.seed_mitre,               name='mitre-seed'),
]
