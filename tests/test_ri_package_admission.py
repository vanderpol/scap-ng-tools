import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

class RIPackageAdmissionTests(unittest.TestCase):
    def test_generated_package_is_admitted_by_pinned_ri(self):
        ri = os.environ.get('SCAP_NG_RI_BINARY')
        package = os.environ.get('SCAP_NG_RI_PACKAGE')
        if not ri or not package:
            self.skipTest('set SCAP_NG_RI_BINARY and SCAP_NG_RI_PACKAGE for package-admission qualification')
        result = subprocess.run([
            sys.executable, str(ROOT / 'scripts/validate_ri_package.py'),
            '--ri', ri, '--package', package,
        ], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('"admitted"', result.stdout)

if __name__ == '__main__':
    unittest.main()
