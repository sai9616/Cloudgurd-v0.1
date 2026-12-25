# CloudGuard

An early-stage, dependency-free Python tool for offline review of infrastructure configuration. It flags public CIDRs, hardcoded secrets and private keys, public storage, unencrypted storage, open database ports, publicly accessible databases, wildcard IAM, IMDSv1, and disabled logging — each with a severity. Reports omit matched credential values.

## Usage

Requires Python 3.10+. No third-party packages.

```sh
# scan a directory (JSON report on stdout, summary on stderr)
python cloudguard.py /path/to/terraform > report.json

# human-readable table, or SARIF for GitHub code scanning
python cloudguard.py /path/to/terraform --format table
python cloudguard.py /path/to/terraform --format sarif --output cloudguard.sarif

# only show the serious findings
python cloudguard.py /path/to/terraform --min-severity high

# version and tests
python cloudguard.py --version
python -m unittest discover -v
```

Exit code 0 means no findings; 1 means review findings exist; 2 means a bad invocation. The included GitHub Actions workflows run the unit tests on Python 3.10, 3.11 and 3.12 and scan this repository with CloudGuard itself.

## Use in GitHub Actions (CI)

CloudGuard ships a composite action, so you can scan a repository on every push or pull request:

```yaml
# .github/workflows/cloudguard.yml
name: cloudguard
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only needed for the code-scanning upload below
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sai9616/Cloudgurd-v0.1@v1
        with:
          path: .                 # directory to scan (default ".")
          format: sarif           # json | table | sarif (default "sarif")
          output: cloudguard.sarif # report file (default "cloudguard.sarif")
          min-severity: low       # high | medium | low (default "low")
          fail-on: none           # none | any — fail the build on findings (default "none")
      # Optional: surface findings in the Security tab (public repos / GitHub Advanced Security)
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: cloudguard.sarif
```

`@v1` tracks the latest `v1.x` release; pin a full version (for example `@v1.1.1`) for fully reproducible runs. Set `fail-on: any` to turn findings into a failing check. Drop the `upload-sarif` step (and `security-events` permission) if you only want the report as a build artifact.

### Severity

Every finding carries a severity — `HIGH`, `MEDIUM` or `LOW` — and the report is sorted most-severe first.

### Suppressing a finding

Add a comment on the offending line:

```hcl
cidr_blocks = ["0.0.0.0/0"]  # cloudguard:ignore
cidr_blocks = ["0.0.0.0/0"]  # cloudguard:ignore PUBLIC_SSH_REVIEW
```

`cloudguard:ignore` alone skips every rule on that line; followed by rule names, it skips only those.

## Rules

12 rules: PUBLIC_SSH_REVIEW, AWS_KEY_REVIEW, SECRET_REVIEW, PRIVATE_KEY_REVIEW, PUBLIC_S3_REVIEW, PUBLIC_ACL_REVIEW, PUBLIC_RDS_REVIEW, UNENCRYPTED_STORAGE, OPEN_DB_PORT_REVIEW, WILDCARD_IAM_REVIEW, IMDSV1_REVIEW, LOGGING_DISABLED_REVIEW.

## Limitations

This is a line-based heuristic scanner, not an HCL parser or a live AWS audit. Findings are review hints, not proof of exposure. False positives and false negatives are possible. Files over 2 MB and symlinks are skipped, and files that cannot be read are skipped. Never rely on this tool alone to establish security. Review reports before sharing them.

## Changelog

### v1.1.2
- Bumped the internal version so `cloudguard.py --version` (and the SARIF tool version) reports the current release instead of `1.0.0`. No rule or behaviour changes.

### v1.1.1
- Renamed the Action to "CloudGuard IaC Scanner" so it can be listed on the GitHub Marketplace (Marketplace action names must be globally unique). The tool, the `uses:` reference and the Action inputs are unchanged.

### v1.1.0
- Added a composite GitHub Action (`action.yml`) so CloudGuard can run in any repository's CI; inputs for `path`, `format`, `output`, `min-severity` and `fail-on`. The tool itself (rules, output) is unchanged from v1.0.0.
- Added a workflow that scans this repository with CloudGuard on every push and pull request.

### v1.0.0
- Added severity levels (HIGH / MEDIUM / LOW) to every finding; output is sorted most-severe first.
- Five new rules: PRIVATE_KEY_REVIEW, PUBLIC_RDS_REVIEW, WILDCARD_IAM_REVIEW, IMDSV1_REVIEW, LOGGING_DISABLED_REVIEW (12 rules total).
- New output formats: `--format table` and `--format sarif` (SARIF for GitHub code scanning), plus `--output FILE` and `--min-severity`.
- Inline suppressions via `# cloudguard:ignore` (optionally with rule names).
- The severity summary prints to stderr so a redirected report on stdout stays clean.

### v0.3.0
- New rules: UNENCRYPTED_STORAGE, OPEN_DB_PORT_REVIEW, PUBLIC_ACL_REVIEW.

### v0.2.1
- Report file paths always use forward slashes, so output is identical across platforms.

### v0.2.0
- UTF-8 reads for consistent cross-platform results; unreadable files skipped instead of stopping the scan; added `--version`; added a GitHub Actions test workflow and fixed the documented test command; added tests for AWS-key detection and suffix filtering.

### v0.1.0
- Initial release — four rules.

## Roadmap

Still ahead, and deliberately not rushed into 1.0:
- **Structured HCL parsing** — understand Terraform blocks and attributes instead of matching lines (needs a parser; a significant change).
- **Optional live, read-only AWS auditing** — opt-in checks against a real account (needs credentials and a cloud SDK; kept separate from the offline core).
- More rules, policy packs, and stable rule IDs.

Contributions and reproducible test cases are welcome. No adoption or download statistics are claimed.
