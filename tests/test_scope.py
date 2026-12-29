import unittest
from core.scope import normalize_target, validate_scope, ScopeError

class ScopeTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_target("example.com"), "https://example.com")
    def test_allowlisted_subdomain(self):
        validate_scope("https://app.example.com", ["example.com"])
    def test_out_of_scope(self):
        with self.assertRaises(ScopeError):
            validate_scope("https://notexample.com", ["example.com"])

if __name__ == "__main__":
    unittest.main()
