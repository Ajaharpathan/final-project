import ast
from difflib import SequenceMatcher
import json
import re
import subprocess
import sys
from radon.complexity import cc_visit
from radon.metrics import mi_visit


def _normalize_code_lines(code_text):
    normalized = []
    for idx, raw_line in enumerate(code_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith('#') or stripped.startswith('//'):
            continue
        compact = re.sub(r'\s+', ' ', stripped)
        normalized.append((idx, compact))
    return normalized


def detect_project_duplicates(source_files, window_size=5, threshold=0.85):
    file_blocks = []
    total_meaningful_lines = 0

    for sf in source_files:
        try:
            with sf.file.open('rb') as fp:
                text = fp.read().decode('utf-8', errors='replace')
        except Exception:
            continue

        norm_lines = _normalize_code_lines(text)
        total_meaningful_lines += len(norm_lines)

        for i in range(0, len(norm_lines) - window_size + 1):
            chunk = norm_lines[i:i + window_size]
            snippet = '\n'.join(line_text for _, line_text in chunk)
            file_blocks.append({
                'file_id': sf.id,
                'filename': sf.original_filename,
                'start_line': chunk[0][0],
                'end_line': chunk[-1][0],
                'snippet': snippet,
            })

    matches = []
    seen_pairs = set()

    for i in range(len(file_blocks)):
        for j in range(i + 1, len(file_blocks)):
            b1 = file_blocks[i]
            b2 = file_blocks[j]

            if b1['file_id'] == b2['file_id'] and abs(b1['start_line'] - b2['start_line']) < window_size:
                continue

            ratio = SequenceMatcher(None, b1['snippet'], b2['snippet']).ratio()
            if ratio >= threshold:
                pair_key = (
                    min((b1['file_id'], b1['start_line']), (b2['file_id'], b2['start_line'])),
                    max((b1['file_id'], b1['start_line']), (b2['file_id'], b2['start_line'])),
                )
                if pair_key in seen_pairs:
                    continue
                seen_pairs.add(pair_key)

                matches.append({
                    'file_a': b1['filename'],
                    'file_a_lines': f"L{b1['start_line']}–L{b1['end_line']}",
                    'file_b': b2['filename'],
                    'file_b_lines': f"L{b2['start_line']}–L{b2['end_line']}",
                    'similarity': round(ratio * 100, 1),
                    'sample': b1['snippet'][:160],
                })

    matches.sort(key=lambda m: m['similarity'], reverse=True)
    top_matches = matches[:10]

    duplicated_lines_est = len(top_matches) * window_size
    duplication_pct = (
        min(100.0, round((duplicated_lines_est / total_meaningful_lines) * 100, 1))
        if total_meaningful_lines > 0
        else 0.0
    )

    return {
        'duplicate_count': len(top_matches),
        'duplication_percentage': duplication_pct,
        'matches': top_matches,
    }


def generate_ai_guidance(scan_result):
    if not scan_result or scan_result.status != 'completed':
        return ["Fix syntax errors first so full static and AI guidance can run."]

    tips = []
    bandit_issues = (scan_result.raw_findings or {}).get('bandit', [])
    complexity_blocks = (scan_result.raw_findings or {}).get('radon', {}).get('complexity_blocks', [])

    for issue in bandit_issues:
        tid = issue.get('test_id', '')
        line = issue.get('line', '?')
        if tid in ('B105', 'B106', 'B107', 'SEC-SECRET'):
            tips.append(
                f"Line {line} ({tid}): Move hardcoded credentials/secrets into a .env file and load them via environment variables."
            )
        elif tid in ('B608', 'SEC-SQLI'):
            tips.append(
                f"Line {line} ({tid}): Replace concatenated/formatted SQL with parameterized queries (?, %s) to prevent SQL injection."
            )
        elif tid in ('B301', 'B307', 'B102', 'JS-EVAL'):
            tips.append(
                f"Line {line} ({tid}): Avoid eval()/exec()/unsafe deserialization on untrusted input; use strict JSON parsing."
            )
        elif tid in ('B303', 'B324', 'JAVA-CRYPTO'):
            tips.append(
                f"Line {line} ({tid}): Replace weak hash algorithms (MD5/SHA-1) with SHA-256 or strong password hashers."
            )
        else:
            tips.append(
                f"Line {line} ({tid} - {issue.get('test_name')}): {issue.get('message')}"
            )

    for block in complexity_blocks:
        if block.get('complexity', 0) > 5:
            tips.append(
                f"Refactor '{block.get('name')}' (Line {block.get('line')}, Complexity {block.get('complexity')}): Split nested branches into smaller helper functions."
            )

    if scan_result.maintainability_index < 70:
        tips.append(
            f"Maintainability Index is {scan_result.maintainability_index}/100: Add clear documentation and modularize large blocks."
        )

    if not tips:
        tips.append(
            "Clean bill of health: Zero security vulnerabilities, low cyclomatic complexity, and Grade A maintainability."
        )

    return tips


def analyze_python_source_file(source_file):
    with source_file.file.open('rb') as fp:
        code_text = fp.read().decode('utf-8', errors='replace')

    try:
        tree = ast.parse(code_text, filename=source_file.original_filename)
    except SyntaxError as exc:
        return {
            'status': 'syntax_error',
            'security_issue_count': 0,
            'maintainability_index': 0.0,
            'avg_complexity': 0.0,
            'function_count': 0,
            'class_count': 0,
            'import_count': 0,
            'raw_findings': {
                'error': f"SyntaxError on line {exc.lineno}: {exc.msg}",
                'bandit': [],
                'radon': {'complexity_blocks': []},
            },
        }

    function_count = sum(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) for node in ast.walk(tree)
    )
    class_count = sum(isinstance(node, ast.ClassDef) for node in ast.walk(tree))
    import_count = sum(
        isinstance(node, (ast.Import, ast.ImportFrom)) for node in ast.walk(tree)
    )

    try:
        mi_score = round(float(mi_visit(code_text, multi=True)), 2)
    except Exception:
        mi_score = 0.0

    complexity_blocks = []
    try:
        blocks = cc_visit(code_text)
        for b in blocks:
            complexity_blocks.append({
                'name': b.name,
                'type': b.__class__.__name__.lower(),
                'line': b.lineno,
                'complexity': b.complexity,
            })
        avg_complexity = (
            round(sum(b.complexity for b in blocks) / len(blocks), 2)
            if blocks
            else 1.0
        )
    except Exception:
        avg_complexity = 1.0

    bandit_issues = []
    try:
        cmd = [sys.executable, '-m', 'bandit', '-f', 'json', '-q', source_file.file.path]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if proc.stdout.strip():
            data = json.loads(proc.stdout)
            for item in data.get('results', []):
                cwe_info = item.get('issue_cwe') or {}
                bandit_issues.append({
                    'test_id': item.get('test_id', ''),
                    'test_name': item.get('test_name', ''),
                    'severity': item.get('issue_severity', 'LOW'),
                    'confidence': item.get('issue_confidence', 'LOW'),
                    'line': item.get('line_number', 0),
                    'message': item.get('issue_text', ''),
                    'cwe': cwe_info.get('id'),
                })
    except Exception:
        pass

    return {
        'status': 'completed',
        'security_issue_count': len(bandit_issues),
        'maintainability_index': mi_score,
        'avg_complexity': avg_complexity,
        'function_count': function_count,
        'class_count': class_count,
        'import_count': import_count,
        'raw_findings': {
            'bandit': bandit_issues,
            'radon': {
                'complexity_blocks': complexity_blocks,
            },
        },
    }


def analyze_javascript_source_file(source_file):
    with source_file.file.open('rb') as fp:
        code_text = fp.read().decode('utf-8', errors='replace')

    lines = code_text.splitlines()
    findings = []

    js_rules = [
        (r'\beval\s*\(', 'JS-EVAL', 'unsafe_eval', 'HIGH', 95, 'Avoid eval() on dynamic expressions.'),
        (r'\bnew\s+Function\s*\(', 'JS-FUNC', 'dynamic_function', 'HIGH', 95, 'Avoid dynamic Function() constructor.'),
        (r'\.innerHTML\s*=', 'JS-XSS', 'dom_xss_sink', 'MEDIUM', 79, 'Assigning untrusted data to innerHTML risks XSS; prefer textContent.'),
        (r'\bdocument\.write\s*\(', 'JS-XSS', 'document_write', 'MEDIUM', 79, 'Avoid document.write() due to XSS and blocking behavior.'),
        (r'(api[_-]?key|secret|password|token)\s*[:=]\s*[\'"][^\'"]{6,}[\'"]', 'SEC-SECRET', 'hardcoded_secret', 'HIGH', 259, 'Possible hardcoded secret/token in JavaScript source.'),
    ]

    for idx, line in enumerate(lines, start=1):
        if line.strip().startswith('//'):
            continue
        for pattern, tid, tname, sev, cwe, msg in js_rules:
            if re.search(pattern, line, flags=re.IGNORECASE):
                findings.append({
                    'test_id': tid,
                    'test_name': tname,
                    'severity': sev,
                    'confidence': 'HIGH',
                    'line': idx,
                    'message': msg,
                    'cwe': cwe,
                })

    fn_count = len(re.findall(r'\bfunction\b|=>', code_text))
    cls_count = len(re.findall(r'\bclass\s+\w+', code_text))
    imp_count = len(re.findall(r'\b(import|require)\b', code_text))
    branch_count = len(re.findall(r'\b(if|else if|for|while|case|catch|\?\s*:)\b', code_text))
    avg_cx = round(1.0 + (branch_count / max(1, fn_count)), 2)
    mi_score = round(max(10.0, min(100.0, 95.0 - (len(lines) * 0.15) - (branch_count * 1.5) - (len(findings) * 8.0))), 2)

    return {
        'status': 'completed',
        'security_issue_count': len(findings),
        'maintainability_index': mi_score,
        'avg_complexity': avg_cx,
        'function_count': fn_count,
        'class_count': cls_count,
        'import_count': imp_count,
        'raw_findings': {
            'bandit': findings,
            'radon': {'complexity_blocks': []},
        },
    }


def analyze_java_source_file(source_file):
    with source_file.file.open('rb') as fp:
        code_text = fp.read().decode('utf-8', errors='replace')

    lines = code_text.splitlines()
    findings = []

    java_rules = [
        (r'Statement\s+\w+.*execute(Query|Update)?\s*\(.*\+', 'SEC-SQLI', 'sql_injection_concat', 'HIGH', 89, 'Possible SQL injection via string concatenation; use PreparedStatement.'),
        (r'Runtime\.getRuntime\(\)\.exec\s*\(', 'JAVA-CMD', 'command_injection', 'HIGH', 78, 'Runtime.exec() can allow command injection if inputs are unvalidated.'),
        (r'MessageDigest\.getInstance\s*\(\s*[\'"](MD5|SHA-1|SHA1)[\'"]', 'JAVA-CRYPTO', 'weak_hash', 'MEDIUM', 327, 'Weak cryptographic hash (MD5/SHA-1); use SHA-256 or SHA-512.'),
        (r'(password|secret|apiKey)\s*=\s*"[^"]{4,}"', 'SEC-SECRET', 'hardcoded_secret', 'HIGH', 259, 'Hardcoded credential string detected in Java source.'),
    ]

    for idx, line in enumerate(lines, start=1):
        if line.strip().startswith('//'):
            continue
        for pattern, tid, tname, sev, cwe, msg in java_rules:
            if re.search(pattern, line):
                findings.append({
                    'test_id': tid,
                    'test_name': tname,
                    'severity': sev,
                    'confidence': 'HIGH',
                    'line': idx,
                    'message': msg,
                    'cwe': cwe,
                })

    cls_count = len(re.findall(r'\b(class|interface|enum)\s+\w+', code_text))
    fn_count = len(re.findall(r'\b(public|private|protected|static)\s+[\w<>\[\]]+\s+\w+\s*\(', code_text))
    imp_count = len(re.findall(r'^\s*import\s+', code_text, flags=re.MULTILINE))
    branch_count = len(re.findall(r'\b(if|for|while|case|catch)\b', code_text))
    avg_cx = round(1.0 + (branch_count / max(1, fn_count)), 2)
    mi_score = round(max(10.0, min(100.0, 94.0 - (len(lines) * 0.12) - (branch_count * 1.4) - (len(findings) * 8.0))), 2)

    return {
        'status': 'completed',
        'security_issue_count': len(findings),
        'maintainability_index': mi_score,
        'avg_complexity': avg_cx,
        'function_count': fn_count,
        'class_count': cls_count,
        'import_count': imp_count,
        'raw_findings': {
            'bandit': findings,
            'radon': {'complexity_blocks': []},
        },
    }


def run_static_analysis(source_file):
    if source_file.language == 'python':
        return analyze_python_source_file(source_file)
    if source_file.language == 'javascript':
        return analyze_javascript_source_file(source_file)
    if source_file.language == 'java':
        return analyze_java_source_file(source_file)
    return None