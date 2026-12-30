from django.contrib import messages
from django.contrib.auth import login
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from .forms import UserRegisterForm
from analyzer.views import get_accessible_projects




@login_required
def workspace_view(request):
    projects = get_accessible_projects(request.user)
    return render(request, 'core/workspace.html', {'projects': projects})



def home_view(request):
    if request.user.is_authenticated:
        return redirect('workspace')
    return render(request, 'core/home.html')


def register_view(request):
    if request.user.is_authenticated:
        return redirect('workspace')

    if request.method == 'POST':
        form = UserRegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, f"Welcome to CodeGuardian AI, {user.username}! Your role is Developer.")
            return redirect('workspace')
    else:
        form = UserRegisterForm()

    return render(request, 'core/register.html', {'form': form})


@login_required
def workspace_view(request):
    return render(request, 'core/workspace.html')