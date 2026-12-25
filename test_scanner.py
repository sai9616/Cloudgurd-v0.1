import tempfile
import unittest
from pathlib import Path
from cloudguard import scan, RULES, HIGH, MEDIUM, LOW


def _rules(findings):
    return {f['rule'] for f in findings}


class ScannerTests(unittest.TestCase):
    def test_findings(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'main.tf').write_text('cidr_blocks = ["0.0.0.0/0"]\nblock_public_acls = false\n')
            self.assertEqual(_rules(scan(p)), {'PUBLIC_SSH_REVIEW', 'PUBLIC_S3_REVIEW'})

    def test_clean(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'main.tf').write_text('cidr_blocks = ["10.0.0.0/16"]\nstorage_encrypted = true\n')
            self.assertEqual(scan(p), [])

    def test_no_secret_in_report(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / '.env').write_text('password="example-only-password"')
            self.assertEqual(len(scan(p)), 1)
            self.assertNotIn('example-only-password', str(scan(p)))

    def test_aws_key(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'creds.tfvars').write_text('key = "AKIAIOSFODNN7EXAMPLE"\n')
            self.assertEqual(_rules(scan(p)), {'AWS_KEY_REVIEW'})

    def test_ignored_suffix(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'notes.txt').write_text('cidr_blocks = ["0.0.0.0/0"]')
            self.assertEqual(scan(p), [])

    def test_report_paths_use_forward_slashes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'modules' / 'vpc').mkdir(parents=True)
            (p / 'modules' / 'vpc' / 'net.tf').write_text('cidr_blocks = ["0.0.0.0/0"]')
            paths = {f['file'] for f in scan(p)}
            self.assertEqual(paths, {'modules/vpc/net.tf'})
            self.assertNotIn('\\', ''.join(paths))

    def test_unencrypted_storage(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'db.tf').write_text('storage_encrypted = false\n')
            self.assertEqual(_rules(scan(p)), {'UNENCRYPTED_STORAGE'})

    def test_open_db_port(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'sg.tf').write_text('from_port = 3306\n')
            self.assertEqual(_rules(scan(p)), {'OPEN_DB_PORT_REVIEW'})

    def test_public_acl(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'bucket.tf').write_text('acl = "public-read"\n')
            self.assertEqual(_rules(scan(p)), {'PUBLIC_ACL_REVIEW'})

    # --- v0.4.0 new rules ---
    def test_private_key(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'key.tf').write_text('-----BEGIN RSA PRIVATE KEY-----\n')
            self.assertEqual(_rules(scan(p)), {'PRIVATE_KEY_REVIEW'})

    def test_public_rds(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'rds.tf').write_text('publicly_accessible = true\n')
            self.assertEqual(_rules(scan(p)), {'PUBLIC_RDS_REVIEW'})

    def test_wildcard_iam(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'policy.json').write_text('"Action": "*"\n')
            self.assertEqual(_rules(scan(p)), {'WILDCARD_IAM_REVIEW'})

    def test_imdsv1(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'ec2.tf').write_text('http_tokens = "optional"\n')
            self.assertEqual(_rules(scan(p)), {'IMDSV1_REVIEW'})

    def test_logging_disabled(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'cfg.tf').write_text('enable_logging = false\n')
            self.assertEqual(_rules(scan(p)), {'LOGGING_DISABLED_REVIEW'})

    # --- v0.4.0 severity ---
    def test_every_finding_has_severity(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'a.tf').write_text('publicly_accessible = true\nenable_logging = false\n')
            for f in scan(p):
                self.assertIn(f['severity'], {HIGH, MEDIUM, LOW})

    def test_sorted_high_before_low(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'a.tf').write_text('enable_logging = false\npublicly_accessible = true\n')
            sevs = [f['severity'] for f in scan(p)]
            self.assertEqual(sevs[0], HIGH)
            self.assertEqual(sevs[-1], LOW)

    def test_all_rules_have_valid_severity(self):
        for name, pattern, severity, message in RULES:
            self.assertIn(severity, {HIGH, MEDIUM, LOW}, name)


if __name__ == '__main__':
    unittest.main()
