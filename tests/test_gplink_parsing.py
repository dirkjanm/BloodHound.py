"""Regression tests for ADUtils.parse_gplink_string (bloodhound/ad/utils.py).

Verified against the pre-fix code: a gPLink attribute containing an
entry without the ';options' suffix crashed with
``ValueError: not enough values to unpack``, and an entry with empty
options crashed with ``invalid literal for int()``. One malformed entry
from a single OU would abort the whole enumeration. Malformed entries
are now skipped with a warning; well-formed entries are unchanged.
"""
import unittest

from bloodhound.ad.utils import ADUtils

GOOD = ("[LDAP://cn={ABC},cn=policies,cn=system,DC=corp,DC=local;0]"
        "[LDAP://cn={DEF},cn=policies,cn=system,DC=corp,DC=local;2]")


class ParseGplinkTests(unittest.TestCase):
    def test_wellformed_unchanged(self):
        self.assertEqual(
            list(ADUtils.parse_gplink_string(GOOD)),
            [('cn={ABC},cn=policies,cn=system,DC=corp,DC=local', 0),
             ('cn={DEF},cn=policies,cn=system,DC=corp,DC=local', 2)])

    def test_missing_options_skipped(self):
        with self.assertLogs(level='WARNING') as cm:
            result = list(ADUtils.parse_gplink_string(
                "[LDAP://cn={ABC},DC=corp,DC=local]" + GOOD))
        self.assertEqual(len(result), 2)
        self.assertTrue(any('gPLink' in m for m in cm.output))

    def test_empty_options_skipped(self):
        with self.assertLogs(level='WARNING') as cm:
            result = list(ADUtils.parse_gplink_string(
                "[LDAP://cn={ABC},DC=corp,DC=local;]"))
        self.assertEqual(result, [])
        self.assertTrue(any('gPLink' in m for m in cm.output))

    def test_empty_input(self):
        self.assertEqual(list(ADUtils.parse_gplink_string('')), [])
        self.assertEqual(list(ADUtils.parse_gplink_string(None)), [])


if __name__ == '__main__':
    unittest.main()
