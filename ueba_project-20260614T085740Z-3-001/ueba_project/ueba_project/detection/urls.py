from django.urls import path
from . import views

urlpatterns = [
    path('run/',            views.run_detection,              name='run-detection'),
    path('profiles/',       views.DailyProfileListView.as_view(), name='profile-list'),
    path('outputs/',        views.DetectionOutputListView.as_view(), name='output-list'),
    path('risk/',           views.RiskListView.as_view(),     name='risk-list'),
    path('models/',         views.ModelArtifactListView.as_view(), name='model-list'),
    path('models/status/',  views.model_status,               name='model-status'),
]
