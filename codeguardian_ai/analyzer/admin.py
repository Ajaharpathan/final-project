from django.contrib import admin
from .models import Project, ScanResult, SourceFile


@admin.register(Project)
class ProjectAdmin(admin.ModelAdmin):
    list_display = ('name', 'owner', 'primary_language', 'created_at')
    list_filter = ('primary_language', 'created_at')
    search_fields = ('name', 'owner__username')


@admin.register(SourceFile)
class SourceFileAdmin(admin.ModelAdmin):
    list_display = ('original_filename', 'project', 'language', 'line_count', 'uploaded_at')
    list_filter = ('language',)
    search_fields = ('original_filename', 'project__name')


@admin.register(ScanResult)
class ScanResultAdmin(admin.ModelAdmin):
    list_display = ('source_file', 'status', 'function_count', 'avg_complexity', 'maintainability_index', 'security_issue_count', 'scanned_at')
    list_filter = ('status',)
    search_fields = ('source_file__original_filename',)