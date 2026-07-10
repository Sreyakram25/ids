from django.urls import path
from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("download/", views.download, name="download"),
    path("explain/<int:row_id>/", views.explain, name="explain"),
]