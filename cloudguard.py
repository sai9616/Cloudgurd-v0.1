"""Offline heuristic scanner for Terraform and local configuration files."""
import argparse
import json
import re
from pathlib import Path

RULES = [
    ('PUBLIC_SSH_REVIEW', re.compile(r'0\.0\.0\.0/0|::/0'), 'Review public CIDR; check whether ingress permits SSH or other sensitive ports.'),
    ('AWS_KEY_REVIEW', re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'), 'Potential AWS access key identifier; verify and rotate if exposed.'),
    ('SECRET_REVIEW', re.compile(r'(?i)\b(?:password|secret_key|api_key)\s*[:=]\s*["\'][^"\'\n]{8,}["\']'), 'Potential hardcoded credential; review and use a secret manager.'),
    ('PUBLIC_S3_REVIEW', re.compile(r'(?i)\b(?:block_public_acls|block_public_policy|restrict_public_buckets|ignore_public_acls)\s*=\s*false'), 'S3 public access protection disabled; review intended exposure.'),
]

def scan(root):
    findings = []
    for path in sorted(root.rglob('*')):
        if path.is_symlink() or not path.is_file() or any(p in {'.git','.terraform','.venv','node_modules'} for p in path.relative_to(root).parts):
            continue
        if path.suffix not in {'.tf','.tfvars','.json','.yaml','.yml','.env'} and path.name != '.env':
            continue
        if path.stat().st_size > 2_000_000:
            continue
        for number, line in enumerate(path.read_text(errors='replace').splitlines(), 1):
            for rule, pattern, message in RULES:
                if pattern.search(line):
                    findings.append({'file':str(path.relative_to(root)), 'line':number,'rule':rule,'message':message})
    return findings

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    if not args.directory.is_dir():
        parser.error('directory must exist')
    findings = scan(args.directory)
    print(json.dumps(findings, indent=2))
    return int(bool(findings))

if __name__ == '__main__':
    raise SystemExit(main())
