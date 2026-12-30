from django.urls import path
from . import views

urlpatterns = [
    path('projects/new/', views.create_project_view, name='create_project'),
    path('projects/<int:project_id>/', views.project_detail_view, name='project_detail'),
    path('projects/<int:project_id>/import-github/', views.import_github_repo_view, name='import_github_repo'),
    path('projects/<int:project_id>/export/', views.export_project_report_json, name='export_project_report'),
    path('files/<int:file_id>/view/', views.view_source_file, name='view_source_file'),
]