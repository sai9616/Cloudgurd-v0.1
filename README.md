# CloudGuard

An early-stage, dependency-free Python tool for offline review of infrastructure configuration. It flags public CIDRs (including potential SSH exposure), disabled S3 public-access protections, and potential hardcoded credentials. Reports omit matched credential values.

## Usage

Requires Python 3.10+.

```sh
python cloudguard.py /path/to/terraform > report.json
python -m unittest discover -s tests -v
```

Exit code 0 means no findings; 1 means review findings exist. To integrate scanning into CI, run the first command against your infrastructure directory. The included GitHub Actions workflow runs unit tests.

## Limitations

This is a line-based heuristic scanner, not an HCL parser or live AWS audit. Public CIDRs are review hints, not proof of SSH exposure. False positives and false negatives are possible. Files over 2 MB and symlinks are skipped. Never rely on this tool alone to establish security. Review reports before sharing them.

## Roadmap

Structured HCL parsing, port-aware ingress checks, more AWS rules, and optional read-only AWS API auditing.

Contributions and reproducible test cases are welcome. No adoption or download statistics are claimed.
