from django.core.files.base import ContentFile
from django.test import TestCase
from .models import Project, SourceFile
from .services import detect_project_duplicates, run_static_analysis


class StaticAnalyzerSecurityTests(TestCase):
    def setUp(self):
        from django.contrib.auth import get_user_model
        User = get_user_model()
        self.user = User.objects.create_user(username='tester', password='StrongPassword123!')
        self.project = Project.objects.create(
            owner=self.user,
            name='Security Suite',
            primary_language='python',
        )

    def test_python_hardcoded_secret_and_sqli_detected(self):
        vulnerable_code = (
            'SECRET_TOKEN = "sk_live_secret_123456"\n'
            'def fetch(cursor, uid):\n'
            '    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
        )
        sf = SourceFile(
            project=self.project,
            original_filename='vuln.py',
            language='python',
            line_count=3,
        )
        sf.file.save('vuln.py', ContentFile(vulnerable_code.encode('utf-8')), save=True)
        result = run_static_analysis(sf)

        self.assertEqual(result['status'], 'completed')
        self.assertGreaterEqual(result['security_issue_count'], 2)

    def test_javascript_eval_detected(self):
        js_code = 'function calc(expr) { return eval(expr); }\n'
        sf = SourceFile(
            project=self.project,
            original_filename='calc.js',
            language='javascript',
            line_count=1,
        )
        sf.file.save('calc.js', ContentFile(js_code.encode('utf-8')), save=True)
        result = run_static_analysis(sf)

        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['security_issue_count'], 1)

    def test_duplicate_code_detection(self):
        shared_block = (
            "def compute_fee(amount):\n"
            "    tax = amount * 0.18\n"
            "    gateway = amount * 0.02\n"
            "    total = amount + tax + gateway\n"
            "    return round(total, 2)\n"
        )
        sf1 = SourceFile(project=self.project, original_filename='a.py', language='python', line_count=5)
        sf1.file.save('a.py', ContentFile(shared_block.encode('utf-8')), save=True)

        sf2 = SourceFile(project=self.project, original_filename='b.py', language='python', line_count=5)
        sf2.file.save('b.py', ContentFile(shared_block.encode('utf-8')), save=True)

        dup = detect_project_duplicates([sf1, sf2])
        self.assertGreaterEqual(dup['duplicate_count'], 1)