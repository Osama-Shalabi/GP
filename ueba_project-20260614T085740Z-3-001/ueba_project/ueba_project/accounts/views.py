"""accounts/views.py — Authentication & user management API"""
from rest_framework import generics, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.authtoken.models import Token
from django.utils import timezone

from .models import UEBAUser, AuditLog
from .serializers import UserSerializer, RegisterSerializer, LoginSerializer, AuditLogSerializer
from .permissions import IsAdminOnly


def get_client_ip(request):
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    return x_forwarded_for.split(',')[0] if x_forwarded_for else request.META.get('REMOTE_ADDR')


@api_view(['POST'])
@permission_classes([AllowAny])
def login_view(request):
    """POST /api/auth/login/ — Returns token on success"""
    serializer = LoginSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    user = serializer.validated_data['user']
    token, _ = Token.objects.get_or_create(user=user)

    # Update last login IP & audit
    ip = get_client_ip(request)
    user.last_login_ip = ip
    user.save(update_fields=['last_login_ip'])
    AuditLog.objects.create(user=user, action=AuditLog.ACTION_LOGIN, ip_address=ip)

    return Response({
        'token': token.key,
        'user': UserSerializer(user).data,
    })


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def logout_view(request):
    """POST /api/auth/logout/"""
    AuditLog.objects.create(
        user=request.user,
        action=AuditLog.ACTION_LOGOUT,
        ip_address=get_client_ip(request)
    )
    request.user.auth_token.delete()
    return Response({'detail': 'Logged out.'})


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def me_view(request):
    """GET /api/auth/me/ — Current user profile"""
    return Response(UserSerializer(request.user).data)


class UserListView(generics.ListCreateAPIView):
    """GET/POST /api/auth/users/ — Admin only"""
    queryset = UEBAUser.objects.all().order_by('username')
    serializer_class = UserSerializer
    permission_classes = [IsAdminOnly]

    def create(self, request, *args, **kwargs):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        AuditLog.objects.create(
            user=request.user,
            action=AuditLog.ACTION_USER_MGMT,
            description=f"Created user: {user.username}",
        )
        return Response(UserSerializer(user).data, status=status.HTTP_201_CREATED)


class UserDetailView(generics.RetrieveUpdateDestroyAPIView):
    """GET/PATCH/DELETE /api/auth/users/<id>/"""
    queryset = UEBAUser.objects.all()
    serializer_class = UserSerializer
    permission_classes = [IsAdminOnly]


class AuditLogListView(generics.ListAPIView):
    """GET /api/auth/audit-logs/ — Admin sees all, analysts see own logs"""
    queryset = AuditLog.objects.select_related('user').all()
    serializer_class = AuditLogSerializer
    permission_classes = [IsAuthenticated]
    filterset_fields = ['action', 'user']

    def get_queryset(self):
        queryset = super().get_queryset()
        user_id = self.request.query_params.get('user')
        action = self.request.query_params.get('action')

        if not self.request.user.is_system_admin:
            queryset = queryset.filter(user=self.request.user)
        elif user_id:
            queryset = queryset.filter(user_id=user_id)

        if action:
            queryset = queryset.filter(action=action)

        return queryset
