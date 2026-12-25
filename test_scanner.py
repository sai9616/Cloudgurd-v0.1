import tempfile
import unittest
from pathlib import Path
from cloudguard import scan


class ScannerTests(unittest.TestCase):
    def test_findings(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'main.tf').write_text('cidr_blocks = ["0.0.0.0/0"]\nblock_public_acls = false\n')
            self.assertEqual({f['rule'] for f in scan(p)}, {'PUBLIC_SSH_REVIEW', 'PUBLIC_S3_REVIEW'})

    def test_clean(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'main.tf').write_text('cidr_blocks = ["10.0.0.0/16"]')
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
            self.assertEqual({f['rule'] for f in scan(p)}, {'AWS_KEY_REVIEW'})

    def test_ignored_suffix(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'notes.txt').write_text('cidr_blocks = ["0.0.0.0/0"]')
            self.assertEqual(scan(p), [])


if __name__ == '__main__':
    unittest.main()
