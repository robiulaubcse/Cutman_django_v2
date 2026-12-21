"""
Legacy serverless API routes mounted under ``/api/`` by ``config/urls.py``.

Paths are registered without trailing slashes to match the exact URLs the
frontend already calls (``/api/health``, ``/api/planner/suggest``, …).
"""
from django.urls import path

from . import views

urlpatterns = [
    path("health", views.health, name="api-health"),
    path("planner/suggest", views.PlannerSuggestView.as_view(), name="api-planner-suggest"),
    path(
        "drive/upload-session",
        views.DriveUploadSessionView.as_view(),
        name="api-drive-upload-session",
    ),
    path("drive/file", views.DriveFileView.as_view(), name="api-drive-file"),
]
