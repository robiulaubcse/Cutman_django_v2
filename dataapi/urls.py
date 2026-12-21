from django.urls import path

from . import views

urlpatterns = [
    path("query", views.QueryView.as_view(), name="fs-query"),
    path("count", views.CountView.as_view(), name="fs-count"),
    path("doc", views.DocView.as_view(), name="fs-doc"),
    path("batch", views.BatchView.as_view(), name="fs-batch"),
    path("transaction", views.TransactionView.as_view(), name="fs-transaction"),
    path("stream", views.StreamView.as_view(), name="fs-stream"),
]
