from django.urls import path
from . import views

urlpatterns = [
    path('login/',      views.login_view,       name='auth-login'),
    path('logout/',     views.logout_view,      name='auth-logout'),
    path('me/',         views.me_view,          name='auth-me'),
    path('users/',      views.UserListView.as_view(),   name='user-list'),
    path('users/<int:pk>/', views.UserDetailView.as_view(), name='user-detail'),
    path('audit-logs/', views.AuditLogListView.as_view(), name='audit-logs'),
]
