from django.urls import path

from . import views

urlpatterns = [
    # Session / auth workflows (legacy firebase/auth surface)
    path("login", views.LoginView.as_view(), name="auth-login"),
    path("register", views.RegisterView.as_view(), name="auth-register"),
    path("refresh", views.RefreshView.as_view(), name="auth-refresh"),
    path("logout", views.LogoutView.as_view(), name="auth-logout"),
    path("me", views.MeView.as_view(), name="auth-me"),
    path("change-password", views.ChangePasswordView.as_view(), name="auth-change-password"),
    path("reauth", views.ReauthView.as_view(), name="auth-reauth"),
    path("send-reset-email", views.SendResetEmailView.as_view(), name="auth-send-reset-email"),
    path("reset-password", views.ResetPasswordView.as_view(), name="auth-reset-password"),
    # Google OAuth2 popup sign-in (authorization-code flow, see views.py)
    path("google/authorize", views.GoogleAuthorizeView.as_view(), name="auth-google-authorize"),
    path("google/callback", views.GoogleCallbackView.as_view(), name="auth-google-callback"),
    path("google/status", views.GoogleStatusView.as_view(), name="auth-google-status"),
]
