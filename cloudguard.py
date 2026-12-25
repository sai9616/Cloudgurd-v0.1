"""Offline heuristic scanner for Terraform and local configuration files."""
import argparse
import json
import re
import sys
from pathlib import Path

__version__ = '1.1.2'

HIGH, MEDIUM, LOW = 'HIGH', 'MEDIUM', 'LOW'
_RANK = {HIGH: 0, MEDIUM: 1, LOW: 2}
_SARIF_LEVEL = {HIGH: 'error', MEDIUM: 'warning', LOW: 'note'}

# (rule, pattern, severity, message)
RULES = [
    ('PUBLIC_SSH_REVIEW', re.compile(r'0\.0\.0\.0/0|::/0'), MEDIUM,
     'Review public CIDR; check whether ingress permits SSH or other sensitive ports.'),
    ('AWS_KEY_REVIEW', re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'), HIGH,
     'Potential AWS access key identifier; verify and rotate if exposed.'),
    ('SECRET_REVIEW', re.compile(r'(?i)\b(?:password|secret_key|api_key)\s*[:=]\s*["\'][^"\'\n]{8,}["\']'), HIGH,
     'Potential hardcoded credential; review and use a secret manager.'),
    ('PRIVATE_KEY_REVIEW', re.compile(r'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----'), HIGH,
     'Hardcoded private key material; move it to a secret manager and rotate it.'),
    ('PUBLIC_S3_REVIEW', re.compile(r'(?i)\b(?:block_public_acls|block_public_policy|restrict_public_buckets|ignore_public_acls)\s*=\s*false'), HIGH,
     'S3 public access protection disabled; review intended exposure.'),
    ('PUBLIC_ACL_REVIEW', re.compile(r'(?i)\bacl\s*=\s*["\']public-read(?:-write)?["\']'), HIGH,
     'Object storage ACL is public-read; review intended exposure.'),
    ('PUBLIC_RDS_REVIEW', re.compile(r'(?i)\bpublicly_accessible\s*=\s*true'), HIGH,
     'Database instance is publicly accessible; confirm this is intended.'),
    ('UNENCRYPTED_STORAGE', re.compile(r'(?i)\b(?:storage_encrypted|encrypted)\s*=\s*false\b'), MEDIUM,
     'Storage encryption is disabled; enable encryption at rest.'),
    ('OPEN_DB_PORT_REVIEW', re.compile(r'(?i)\b(?:from_port|to_port)\s*=\s*"?(?:1433|3306|5432|6379|9200|27017|5984)"?\b'), MEDIUM,
     'Database or admin port in a network rule; confirm it is not reachable from public CIDRs.'),
    ('WILDCARD_IAM_REVIEW', re.compile(r'(?i)"?(?:action|resource)s?"?\s*[:=]\s*\[?\s*"\*"'), MEDIUM,
     'Wildcard IAM action or resource ("*"); scope permissions to what is needed.'),
    ('IMDSV1_REVIEW', re.compile(r'(?i)\bhttp_tokens\s*=\s*["\']optional["\']'), MEDIUM,
     'Instance metadata allows IMDSv1; require IMDSv2 (http_tokens = "required").'),
    ('LOGGING_DISABLED_REVIEW', re.compile(r'(?i)\b(?:enable_logging|logging_enabled|enable_log_file_validation)\s*=\s*false'), LOW,
     'Logging appears disabled; enable it for auditability.'),
]
_RULE_IDS = [r[0] for r in RULES]

SCANNED_SUFFIXES = {'.tf', '.tfvars', '.json', '.yaml', '.yml', '.env'}
SKIP_DIRS = {'.git', '.terraform', '.venv', 'node_modules'}
MAX_BYTES = 2_000_000
_IGNORE = re.compile(r'cloudguard:ignore(?:\s+([A-Z_,\s]+?))?(?:\s|$|#|//)')


def _ignored_rules(line):
    """Return None (nothing ignored), 'ALL', or a set of rule names to skip on this line."""
    m = _IGNORE.search(line)
    if not m:
        return None
    names = m.group(1)
    if not names or not names.strip():
        return 'ALL'
    return {n.strip() for n in names.replace(',', ' ').split() if n.strip()}


def scan(root):
    findings = []
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix not in SCANNED_SUFFIXES and path.name != '.env':
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            # Skip files we cannot stat or read (permissions, broken paths).
            continue
        rel = path.relative_to(root).as_posix()
        for number, line in enumerate(text.splitlines(), 1):
            ignore = _ignored_rules(line)
            if ignore == 'ALL':
                continue
            for rule, pattern, severity, message in RULES:
                if ignore and rule in ignore:
                    continue
                if pattern.search(line):
                    findings.append({'file': rel, 'line': number, 'rule': rule,
                                     'severity': severity, 'message': message})
    findings.sort(key=lambda f: (_RANK[f['severity']], f['file'], f['line']))
    return findings


def filter_severity(findings, min_severity):
    if not min_severity:
        return findings
    threshold = _RANK[min_severity.upper()]
    return [f for f in findings if _RANK[f['severity']] <= threshold]


def summary(findings):
    counts = {HIGH: 0, MEDIUM: 0, LOW: 0}
    for f in findings:
        counts[f['severity']] += 1
    return (f"CloudGuard: {len(findings)} finding(s) — "
            f"{counts[HIGH]} high, {counts[MEDIUM]} medium, {counts[LOW]} low")


def render_table(findings):
    if not findings:
        return "No findings."
    rows = [(f['severity'], f['rule'], f"{f['file']}:{f['line']}", f['message']) for f in findings]
    head = ('SEVERITY', 'RULE', 'LOCATION', 'MESSAGE')
    widths = [max(len(r[i]) for r in (head,) + tuple(rows)) for i in range(3)]
    out = []
    out.append(f"{head[0]:<{widths[0]}}  {head[1]:<{widths[1]}}  {head[2]:<{widths[2]}}  {head[3]}")
    out.append(f"{'-'*widths[0]}  {'-'*widths[1]}  {'-'*widths[2]}  {'-'*7}")
    for sev, rule, loc, msg in rows:
        out.append(f"{sev:<{widths[0]}}  {rule:<{widths[1]}}  {loc:<{widths[2]}}  {msg}")
    return "\n".join(out)


def render_sarif(findings):
    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "CloudGuard",
                "version": __version__,
                "informationUri": "https://github.com/sai9616/Cloudgurd-v0.1",
                "rules": [{"id": r[0], "shortDescription": {"text": r[3]}} for r in RULES],
            }},
            "results": [{
                "ruleId": f['rule'],
                "level": _SARIF_LEVEL[f['severity']],
                "message": {"text": f['message']},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f['file']},
                    "region": {"startLine": f['line']},
                }}],
            } for f in findings],
        }],
    }
    return json.dumps(doc, indent=2)


def render(findings, fmt):
    if fmt == 'table':
        return render_table(findings)
    if fmt == 'sarif':
        return render_sarif(findings)
    return json.dumps(findings, indent=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--format', choices=('json', 'table', 'sarif'), default='json',
                        help='output format (default: json)')
    parser.add_argument('--min-severity', choices=('high', 'medium', 'low'),
                        help='only report findings at or above this severity')
    parser.add_argument('--output', type=Path, help='write the report to this file instead of stdout')
    parser.add_argument('--version', action='version', version=f'CloudGuard {__version__}')
    args = parser.parse_args()
    if not args.directory.is_dir():
        parser.error('directory must exist')
    findings = filter_severity(scan(args.directory), args.min_severity)
    report = render(findings, args.format)
    if args.output:
        args.output.write_text(report + "\n", encoding='utf-8')
    else:
        print(report)
    # Human summary goes to stderr so a redirected report on stdout stays clean.
    print(summary(findings), file=sys.stderr)
    return int(bool(findings))


if __name__ == '__main__':
    raise SystemExit(main())
