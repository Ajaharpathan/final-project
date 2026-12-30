import os
from django.conf import settings
from django.db import models


def project_upload_path(instance, filename):
    # Stores uploaded files cleanly per project ID: media/uploads/project_1/app.py
    safe_name = os.path.basename(filename)
    return f"uploads/project_{instance.project.id}/{safe_name}"


class Project(models.Model):
    LANGUAGE_PYTHON = 'python'
    LANGUAGE_JAVA = 'java'
    LANGUAGE_JAVASCRIPT = 'javascript'
    LANGUAGE_MULTI = 'multi'

    LANGUAGE_CHOICES = [
        (LANGUAGE_PYTHON, 'Python'),
        (LANGUAGE_JAVA, 'Java'),
        (LANGUAGE_JAVASCRIPT, 'JavaScript'),
        (LANGUAGE_MULTI, 'Multi-Language (Python / Java / JS)'),
    ]

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='projects',
    )
    name = models.CharField(max_length=150)
    description = models.TextField(blank=True)
    primary_language = models.CharField(
        max_length=20,
        choices=LANGUAGE_CHOICES,
        default=LANGUAGE_PYTHON,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.name} ({self.owner.username})"


class SourceFile(models.Model):
    project = models.ForeignKey(
        Project,
        on_delete=models.CASCADE,
        related_name='files',
    )
    file = models.FileField(upload_to=project_upload_path)
    original_filename = models.CharField(max_length=255)
    language = models.CharField(max_length=20)
    line_count = models.PositiveIntegerField(default=0)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.original_filename} [{self.language}]"


class ScanResult(models.Model):
    source_file = models.OneToOneField(
        SourceFile,
        on_delete=models.CASCADE,
        related_name='scan_result',
    )
    status = models.CharField(max_length=20, default='completed')  # completed / syntax_error
    function_count = models.PositiveIntegerField(default=0)
    class_count = models.PositiveIntegerField(default=0)
    import_count = models.PositiveIntegerField(default=0)
    avg_complexity = models.FloatField(default=0.0)
    maintainability_index = models.FloatField(default=0.0)
    security_issue_count = models.PositiveIntegerField(default=0)
    raw_findings = models.JSONField(default=dict)
    scanned_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"ScanResult for {self.source_file.original_filename}"