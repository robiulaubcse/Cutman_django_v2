from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("django-admin/", admin.site.urls),
    # Authentication (login / refresh / logout / me / password flows)
    path("api/auth/", include("accounts.urls")),
    # Admin user management + legacy admin endpoints
    path("api/admin/", include("accounts.admin_urls")),
    # Firestore-compatible document API (queries, CRUD, batch, transaction, stream)
    # This is the single contract layer every domain model is served through —
    # it reproduces the exact API surface the existing frontend already uses.
    path("api/fs/", include("dataapi.urls")),
    # Legacy serverless API surface (health, planner suggest, drive)
    path("api/", include("integrations.urls")),
]
