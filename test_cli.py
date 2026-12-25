import json
import tempfile
import unittest
from pathlib import Path
from cloudguard import scan, filter_severity, render_sarif, render_table, HIGH, LOW


def _rules(findings):
    return {f['rule'] for f in findings}


class CliFeatureTests(unittest.TestCase):
    def test_suppress_all_on_line(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'a.tf').write_text('cidr_blocks = ["0.0.0.0/0"] # cloudguard:ignore\n')
            self.assertEqual(scan(p), [])

    def test_suppress_specific_rule(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'a.tf').write_text('cidr_blocks = ["0.0.0.0/0"] # cloudguard:ignore PUBLIC_SSH_REVIEW\n')
            self.assertEqual(scan(p), [])

    def test_suppress_specific_keeps_others(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'a.tf').write_text('publicly_accessible = true # cloudguard:ignore PUBLIC_SSH_REVIEW\n')
            self.assertEqual(_rules(scan(p)), {'PUBLIC_RDS_REVIEW'})

    def test_min_severity_filter(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'a.tf').write_text('publicly_accessible = true\nenable_logging = false\n')
            allf = scan(p)
            self.assertTrue(any(f['severity'] == LOW for f in allf))
            highs = filter_severity(allf, 'high')
            self.assertTrue(highs and all(f['severity'] == HIGH for f in highs))

    def test_sarif_output(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'a.tf').write_text('publicly_accessible = true\n')
            doc = json.loads(render_sarif(scan(p)))
            self.assertEqual(doc['version'], '2.1.0')
            self.assertEqual(len(doc['runs'][0]['results']), 1)
            self.assertEqual(doc['runs'][0]['results'][0]['level'], 'error')

    def test_table_output(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / 'a.tf').write_text('publicly_accessible = true\n')
            t = render_table(scan(p))
            self.assertIn('SEVERITY', t)
            self.assertIn('PUBLIC_RDS_REVIEW', t)


if __name__ == '__main__':
    unittest.main()
