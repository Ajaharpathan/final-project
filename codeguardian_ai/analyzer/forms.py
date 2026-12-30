import os
from django import forms
from .models import Project

ALLOWED_EXTENSIONS = {
    '.py': 'python',
    '.java': 'java',
    '.js': 'javascript',
}
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB limit per source file


class MultipleFileInput(forms.ClearableFileInput):
    allow_multiple_selected = True


class MultipleFileField(forms.FileField):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault('widget', MultipleFileInput(attrs={'class': 'form-control', 'multiple': True}))
        super().__init__(*args, **kwargs)

    def clean(self, data, initial=None):
        single_file_clean = super().clean
        if isinstance(data, (list, tuple)):
            return [single_file_clean(d, initial) for d in data]
        return [single_file_clean(data, initial)]


class ProjectForm(forms.ModelForm):
    class Meta:
        model = Project
        fields = ['name', 'primary_language', 'description']
        widgets = {
            'name': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'e.g., Payment Gateway API'}),
            'primary_language': forms.Select(attrs={'class': 'form-select'}),
            'description': forms.Textarea(attrs={'class': 'form-control', 'rows': 3, 'placeholder': 'Optional notes about this repository or module...'}),
        }


class SourceUploadForm(forms.Form):
    files = MultipleFileField(
        label='Select Source Code Files (.py, .java, .js)',
        help_text='You can select multiple files at once (max 2 MB per file).',
    )

    def clean_files(self):
        uploaded_files = self.cleaned_data.get('files', [])
        if not uploaded_files:
            raise forms.ValidationError('Please select at least one source code file.')

        for uploaded_file in uploaded_files:
            ext = os.path.splitext(uploaded_file.name)[1].lower()
            if ext not in ALLOWED_EXTENSIONS:
                raise forms.ValidationError(
                    f"Unsupported file '{uploaded_file.name}'. Only .py, .java, and .js files are allowed."
                )
            if uploaded_file.size > MAX_FILE_SIZE_BYTES:
                raise forms.ValidationError(
                    f"File '{uploaded_file.name}' exceeds the 2 MB size limit."
                )
        return uploaded_files