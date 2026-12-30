import io
import os
import re
from urllib.request import Request, urlopen
import zipfile
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.files.base import ContentFile
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from core.models import UserProfile
from .forms import ALLOWED_EXTENSIONS, ProjectForm, SourceUploadForm
from .models import Project, ScanResult, SourceFile
from .services import (
    detect_project_duplicates,
    generate_ai_guidance,
    run_static_analysis,
)


def get_accessible_projects(user):
    if hasattr(user, 'profile') and user.profile.role in (
        UserProfile.ROLE_ADMIN,
        UserProfile.ROLE_TEAM_LEAD,
    ):
        return Project.objects.select_related('owner').all()
    return Project.objects.select_related('owner').filter(owner=user)


def _save_and_scan_file(project, raw_bytes, filename):
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return False

    language = ALLOWED_EXTENSIONS[ext]
    text_content = raw_bytes.decode('utf-8', errors='replace')
    line_count = len(text_content.splitlines())

    source_file = SourceFile(
        project=project,
        original_filename=os.path.basename(filename),
        language=language,
        line_count=line_count,
    )
    source_file.file.save(os.path.basename(filename), ContentFile(raw_bytes), save=True)

    analysis_data = run_static_analysis(source_file)
    if analysis_data:
        ScanResult.objects.update_or_create(
            source_file=source_file,
            defaults=analysis_data,
        )
    return True


@login_required
def create_project_view(request):
    if request.method == 'POST':
        form = ProjectForm(request.POST)
        if form.is_valid():
            project = form.save(commit=False)
            project.owner = request.user
            project.save()
            messages.success(request, f"Project '{project.name}' created! Upload files or import a GitHub repository.")
            return redirect('project_detail', project_id=project.id)
    else:
        form = ProjectForm()

    return render(request, 'analyzer/create_project.html', {'form': form})


@login_required
def project_detail_view(request, project_id):
    project = get_object_or_404(get_accessible_projects(request.user), id=project_id)

    if request.method == 'POST':
        upload_form = SourceUploadForm(request.POST, request.FILES)
        if upload_form.is_valid():
            uploaded_files = upload_form.cleaned_data['files']
            saved_count = 0

            for f in uploaded_files:
                raw_bytes = f.read()
                if _save_and_scan_file(project, raw_bytes, f.name):
                    saved_count += 1

            messages.success(request, f"Uploaded and analyzed {saved_count} source file(s) safely.")
            return redirect('project_detail', project_id=project.id)
    else:
        upload_form = SourceUploadForm()

    files = list(project.files.select_related('scan_result').all().order_by('-uploaded_at'))
    duplicate_report = detect_project_duplicates(files)

    completed_scans = [
        f.scan_result for f in files
        if getattr(f, 'scan_result', None) and f.scan_result.status == 'completed'
    ]
    total_security_issues = sum(s.security_issue_count for s in completed_scans)
    avg_maintainability = (
        round(sum(s.maintainability_index for s in completed_scans) / len(completed_scans), 2)
        if completed_scans
        else None
    )

    return render(request, 'analyzer/project_detail.html', {
        'project': project,
        'upload_form': upload_form,
        'files': files,
        'duplicate_report': duplicate_report,
        'total_security_issues': total_security_issues,
        'avg_maintainability': avg_maintainability,
    })


@login_required
def import_github_repo_view(request, project_id):
    project = get_object_or_404(get_accessible_projects(request.user), id=project_id)
    if request.method != 'POST':
        return redirect('project_detail', project_id=project.id)

    repo_url = request.POST.get('github_url', '').strip().rstrip('/')
    match = re.match(r'^https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?$', repo_url)
    if not match:
        messages.error(request, "Enter a valid public GitHub repository URL (e.g., https://github.com/owner/repo).")
        return redirect('project_detail', project_id=project.id)

    owner, repo = match.group(1), match.group(2)
    imported = 0

    for branch in ('main', 'master'):
        zip_url = f"https://github.com/{owner}/{repo}/archive/refs/heads/{branch}.zip"
        try:
            req = Request(zip_url, headers={'User-Agent': 'CodeGuardian-AI-Scanner'})
            with urlopen(req, timeout=15) as resp:
                zip_bytes = resp.read()
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                for member in zf.infolist():
                    if member.is_dir() or member.file_size > 2 * 1024 * 1024:
                        continue
                    ext = os.path.splitext(member.filename)[1].lower()
                    if ext in ALLOWED_EXTENSIONS:
                        raw_bytes = zf.read(member.filename)
                        if _save_and_scan_file(project, raw_bytes, member.filename):
                            imported += 1
                            if imported >= 20:
                                break
            break
        except Exception:
            continue

    if imported > 0:
        messages.success(request, f"Safely imported and analyzed {imported} file(s) from GitHub ({owner}/{repo}).")
    else:
        messages.warning(request, "Could not fetch .py/.java/.js files from that public repository.")
    return redirect('project_detail', project_id=project.id)


@login_required
def export_project_report_json(request, project_id):
    project = get_object_or_404(get_accessible_projects(request.user), id=project_id)
    files = list(project.files.select_related('scan_result').all())
    duplicate_report = detect_project_duplicates(files)

    payload = {
        'project': {
            'id': project.id,
            'name': project.name,
            'language': project.primary_language,
            'owner': project.owner.username,
        },
        'duplicate_analysis': duplicate_report,
        'files': [],
    }

    for f in files:
        sr = getattr(f, 'scan_result', None)
        payload['files'].append({
            'filename': f.original_filename,
            'language': f.language,
            'line_count': f.line_count,
            'scan': {
                'status': sr.status,
                'security_issue_count': sr.security_issue_count,
                'maintainability_index': sr.maintainability_index,
                'avg_complexity': sr.avg_complexity,
                'functions': sr.function_count,
                'classes': sr.class_count,
                'imports': sr.import_count,
                'findings': sr.raw_findings,
                'ai_guidance': generate_ai_guidance(sr),
            } if sr else None,
        })

    response = JsonResponse(payload, json_dumps_params={'indent': 2})
    response['Content-Disposition'] = f'attachment; filename="{project.name}_report.json"'
    return response


@login_required
def view_source_file(request, file_id):
    source_file = get_object_or_404(
        SourceFile.objects.select_related('project', 'scan_result'),
        id=file_id,
        project__in=get_accessible_projects(request.user),
    )
    with source_file.file.open('rb') as fp:
        code_text = fp.read().decode('utf-8', errors='replace')

    scan_result = getattr(source_file, 'scan_result', None)
    ai_tips = generate_ai_guidance(scan_result)

    return render(request, 'analyzer/view_source.html', {
        'source_file': source_file,
        'project': source_file.project,
        'code_text': code_text,
        'scan_result': scan_result,
        'ai_tips': ai_tips,
    })