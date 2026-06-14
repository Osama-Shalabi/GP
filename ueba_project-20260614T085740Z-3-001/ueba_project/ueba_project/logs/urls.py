from django.urls import path
from . import views

urlpatterns = [
    path('',            views.RawLogFileListView.as_view(), name='log-list'),
    path('upload/',     views.upload_log,                   name='log-upload'),
    path('<int:pk>/',   views.RawLogFileDetailView.as_view(), name='log-detail'),
    path('normalized/', views.normalized_records,           name='normalized-records'),
]
