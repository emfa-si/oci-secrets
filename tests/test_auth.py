import unittest

from oci_secrets.auth import (
    LoginLimiter,
    check_csrf,
    csrf_token,
    hash_password,
    new_session,
    parse_session,
    verify_password,
)


class AuthTests(unittest.TestCase):
    def test_hash_and_verify(self):
        encoded = hash_password("correct horse", n=1024, r=8, p=1)
        self.assertTrue(encoded.startswith("scrypt$1024$8$1$"))
        self.assertNotIn("correct horse", encoded)
        self.assertTrue(verify_password("correct horse", encoded))
        self.assertFalse(verify_password("wrong", encoded))
        self.assertFalse(verify_password("correct horse", "not-a-hash"))
        self.assertFalse(verify_password("correct horse", "scrypt$1$1$1$a$b"))

    def test_session_roundtrip_tamper_and_expiry(self):
        secret = "s" * 40
        token, nonce = new_session(secret, 120, now=1000)
        parsed = parse_session(secret, token, now=1050)
        self.assertEqual(parsed, (1120, nonce))
        self.assertIsNone(parse_session(secret, token, now=1120))
        self.assertIsNone(parse_session(secret, token, now=1121))
        self.assertIsNone(parse_session("x" * 40, token, now=1050))
        self.assertIsNone(parse_session(secret, token + "x", now=1050))
        self.assertIsNone(parse_session(secret, "garbage", now=1050))
        tampered = token[:5] + "z" + token[6:]
        self.assertIsNone(parse_session(secret, tampered, now=1050))

    def test_csrf_derivation(self):
        token, nonce = new_session("s" * 40, 120, now=1000)
        self.assertIsNotNone(token)
        csrf = csrf_token("s" * 40, nonce)
        self.assertTrue(check_csrf("s" * 40, nonce, csrf))
        self.assertFalse(check_csrf("s" * 40, nonce, "wrong"))
        self.assertFalse(check_csrf("s" * 40, nonce, ""))
        other_token, other_nonce = new_session("s" * 40, 120, now=1000)
        self.assertIsNotNone(other_token)
        self.assertNotEqual(csrf, csrf_token("s" * 40, other_nonce))

    def test_login_limiter_window(self):
        limiter = LoginLimiter(max_failures=2, window_seconds=10)
        self.assertTrue(limiter.allowed("1.2.3.4", now=100))
        limiter.record_failure("1.2.3.4", now=100)
        self.assertTrue(limiter.allowed("1.2.3.4", now=101))
        limiter.record_failure("1.2.3.4", now=102)
        self.assertFalse(limiter.allowed("1.2.3.4", now=103))
        self.assertTrue(limiter.allowed("5.6.7.8", now=103))
        self.assertTrue(limiter.allowed("1.2.3.4", now=111))
        limiter.reset("1.2.3.4")
        self.assertTrue(limiter.allowed("1.2.3.4", now=103))


if __name__ == "__main__":
    unittest.main()
