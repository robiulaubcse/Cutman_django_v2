from django.urls import path

from . import views_admin

urlpatterns = [
    # Admin user management (legacy secondary-auth Firebase operations)
    path("users", views_admin.AdminUserCreateView.as_view(), name="admin-user-create"),
    path("users/verify-credentials", views_admin.AdminVerifyCredentialsView.as_view(), name="admin-verify-credentials"),
    path("users/<str:uid>/password", views_admin.AdminSetPasswordView.as_view(), name="admin-set-password"),
    path("users/<str:uid>/send-reset-email", views_admin.AdminSendResetEmailView.as_view(), name="admin-send-reset-email"),
    path("users/<str:uid>", views_admin.AdminDeleteUserView.as_view(), name="admin-delete-user"),
    # Legacy serverless endpoint (contract preserved: 405/401/403/501)
    path("reset-password", views_admin.AdminResetPasswordView.as_view(), name="admin-reset-password"),
]
