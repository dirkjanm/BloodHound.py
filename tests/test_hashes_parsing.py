"""Regression tests for --hashes parsing (bloodhound CLI entry points).

Verified against the pre-fix code: both bloodhound.py and
createforestcache.py crashed with
``ValueError: not enough values to unpack (expected 2, got 1)`` when
--hashes carried a bare 32-hex NT hash (no colon), and with
``too many values to unpack`` on multi-colon values. A bare NT hash is
now accepted (empty LM hash, matching the existing ":NTHASH" case) and
multi-colon input exits with a clear error.
"""
import os
import subprocess
import sys
import unittest

NTHASH = '8846F7EAEE8FB117AD06BDD830B7586C'
LMHASH = 'AAD3B435B51404EEAAD3B435B51404EE'
BASE = ['-u', 'alice', '-d', 'corp.local', '-ns', '127.0.0.1', '--dns-timeout', '1']
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(script, hashes):
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, script), *BASE, '--hashes', hashes],
        capture_output=True, text=True, cwd=ROOT, timeout=60)
    return proc.returncode, proc.stderr + proc.stdout


class HashesParsingTests(unittest.TestCase):
    def test_bare_nthash_accepted(self):
        for script in ('bloodhound.py', 'createforestcache.py'):
            with self.subTest(script=script):
                rc, out = run(script, NTHASH)
                # Parsing must succeed; failure happens later at DNS resolution
                self.assertNotIn('ValueError', out)
                self.assertNotIn('unpack', out)

    def test_lm_nt_pair_accepted(self):
        for script in ('bloodhound.py', 'createforestcache.py'):
            with self.subTest(script=script):
                rc, out = run(script, f'{LMHASH}:{NTHASH}')
                self.assertNotIn('ValueError', out)

    def test_multi_colon_clear_error(self):
        for script in ('bloodhound.py', 'createforestcache.py'):
            with self.subTest(script=script):
                rc, out = run(script, 'aa:bb:cc')
                self.assertEqual(rc, 1)
                self.assertIn('LMHASH:NTHASH', out)
                self.assertNotIn('Traceback', out)


class DnsFailureTests(unittest.TestCase):
    """Unresponsive DNS must produce warnings, not tracebacks.

    Verified pre-fix: pointing -ns at a black-hole server dumped a raw
    dns.resolver.LifetimeTimeout traceback from the KDC query, and the
    user-domain KDC query had no exception handling at all. All four
    SRV queries now warn and continue, ending in the intended
    'Could not find a domain controller' error.
    """

    def test_dns_timeout_no_traceback(self):
        rc, out = run('bloodhound.py', NTHASH)
        self.assertNotIn('Traceback', out)
        self.assertIn('DNS query for', out)
        self.assertIn('Could not find a domain controller', out)

    def test_userdomain_kdc_no_traceback(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, 'bloodhound.py'),
             '-u', 'alice@other.local', '-d', 'corp.local', '-p', 'x',
             '-ns', '127.0.0.1', '--dns-timeout', '1'],
            capture_output=True, text=True, cwd=ROOT, timeout=60)
        out = proc.stderr + proc.stdout
        self.assertNotIn('Traceback', out)
        self.assertIn('Could not find a domain controller', out)


if __name__ == '__main__':
    unittest.main()
