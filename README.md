# CloudGuard

An early-stage, dependency-free Python tool for offline review of infrastructure configuration. It flags public CIDRs (including potential SSH exposure), disabled S3 public-access protections, and potential hardcoded credentials. Reports omit matched credential values.

## Usage

Requires Python 3.10+.

```sh
python cloudguard.py /path/to/terraform > report.json
python -m unittest discover -v
python cloudguard.py --version
```

Exit code 0 means no findings; 1 means review findings exist. To integrate scanning into CI, run the first command against your infrastructure directory. The included GitHub Actions workflow runs the unit tests on Python 3.10, 3.11 and 3.12.

## Limitations

This is a line-based heuristic scanner, not an HCL parser or live AWS audit. Public CIDRs are review hints, not proof of SSH exposure. False positives and false negatives are possible. Files over 2 MB and symlinks are skipped, and files that cannot be read are skipped. Never rely on this tool alone to establish security. Review reports before sharing them.

## Changelog

### v0.2.1
- Report file paths now always use forward slashes, so output is identical on Windows, macOS and Linux.

### v0.2.0
- Files are now read as UTF-8 for consistent results across platforms (previously the OS default encoding).
- Unreadable files (permissions, broken paths) are skipped instead of stopping the scan.
- Added a `--version` flag.
- Added a GitHub Actions workflow that runs the unit tests, and fixed the documented test command (it previously pointed at a non-existent `tests` directory).
- Added tests for AWS access-key detection and suffix filtering.

### v0.1.0
- Initial release.

## Roadmap

Structured HCL parsing, port-aware ingress checks, more AWS rules, and optional read-only AWS API auditing.

Contributions and reproducible test cases are welcome. No adoption or download statistics are claimed.
