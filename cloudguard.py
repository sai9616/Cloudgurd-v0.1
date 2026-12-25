"""Offline heuristic scanner for Terraform and local configuration files."""
import argparse
import json
import re
from pathlib import Path

__version__ = '0.3.0'

RULES = [
    ('PUBLIC_SSH_REVIEW', re.compile(r'0\.0\.0\.0/0|::/0'), 'Review public CIDR; check whether ingress permits SSH or other sensitive ports.'),
    ('AWS_KEY_REVIEW', re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'), 'Potential AWS access key identifier; verify and rotate if exposed.'),
    ('SECRET_REVIEW', re.compile(r'(?i)\b(?:password|secret_key|api_key)\s*[:=]\s*["\'][^"\'\n]{8,}["\']'), 'Potential hardcoded credential; review and use a secret manager.'),
    ('PUBLIC_S3_REVIEW', re.compile(r'(?i)\b(?:block_public_acls|block_public_policy|restrict_public_buckets|ignore_public_acls)\s*=\s*false'), 'S3 public access protection disabled; review intended exposure.'),
    ('UNENCRYPTED_STORAGE', re.compile(r'(?i)\b(?:storage_encrypted|encrypted)\s*=\s*false\b'), 'Storage encryption is disabled; enable encryption at rest.'),
    ('OPEN_DB_PORT_REVIEW', re.compile(r'(?i)\b(?:from_port|to_port)\s*=\s*"?(?:1433|3306|5432|6379|9200|27017|5984)"?\b'), 'Database or admin port in a network rule; confirm it is not reachable from public CIDRs.'),
    ('PUBLIC_ACL_REVIEW', re.compile(r'(?i)\bacl\s*=\s*["\']public-read(?:-write)?["\']'), 'Object storage ACL is public-read; review intended exposure.'),
]

SCANNED_SUFFIXES = {'.tf', '.tfvars', '.json', '.yaml', '.yml', '.env'}
SKIP_DIRS = {'.git', '.terraform', '.venv', 'node_modules'}
MAX_BYTES = 2_000_000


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
        for number, line in enumerate(text.splitlines(), 1):
            for rule, pattern, message in RULES:
                if pattern.search(line):
                    findings.append({'file': path.relative_to(root).as_posix(), 'line': number, 'rule': rule, 'message': message})
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--version', action='version', version=f'CloudGuard {__version__}')
    args = parser.parse_args()
    if not args.directory.is_dir():
        parser.error('directory must exist')
    findings = scan(args.directory)
    print(json.dumps(findings, indent=2))
    return int(bool(findings))


if __name__ == '__main__':
    raise SystemExit(main())
