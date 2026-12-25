import unittest

from oci_secrets.auth import (
    check_csrf,
    csrf_token,
    new_oauth_state,
    new_session,
    parse_oauth_state,
    parse_session,
    pkce_challenge,
)


class AuthTests(unittest.TestCase):
    def test_session_roundtrip_identity_tamper_and_expiry(self):
        secret = "s" * 40
        token, nonce = new_session(secret, 120, "pr-fra-usr-dionis", now=1000)
        parsed = parse_session(secret, token, now=1050)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.expires, 1120)
        self.assertEqual(parsed.nonce, nonce)
        self.assertEqual(parsed.identity, "pr-fra-usr-dionis")
        self.assertIsNone(parse_session(secret, token, now=1120))
        self.assertIsNone(parse_session(secret, token, now=1121))
        self.assertIsNone(parse_session("x" * 40, token, now=1050))
        self.assertIsNone(parse_session(secret, token + "x", now=1050))
        self.assertIsNone(parse_session(secret, "garbage", now=1050))
        tampered = token[:5] + "z" + token[6:]
        self.assertIsNone(parse_session(secret, tampered, now=1050))

    def test_oauth_state_roundtrip_and_tamper(self):
        secret = "s" * 40
        token, state = new_oauth_state(secret, 600, now=1000)
        parsed = parse_oauth_state(secret, token, now=1050)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.state, state.state)
        self.assertEqual(parsed.nonce, state.nonce)
        self.assertEqual(parsed.code_verifier, state.code_verifier)
        self.assertIsNone(parse_oauth_state(secret, token, now=1600))
        self.assertIsNone(parse_oauth_state("x" * 40, token, now=1050))
        self.assertIsNone(parse_oauth_state(secret, token[:-1] + "x", now=1050))

    def test_pkce_challenge_rfc_vector(self):
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        self.assertEqual(pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")

    def test_csrf_derivation(self):
        token, nonce = new_session("s" * 40, 120, "user", now=1000)
        self.assertIsNotNone(token)
        csrf = csrf_token("s" * 40, nonce)
        self.assertTrue(check_csrf("s" * 40, nonce, csrf))
        self.assertFalse(check_csrf("s" * 40, nonce, "wrong"))
        self.assertFalse(check_csrf("s" * 40, nonce, ""))
        other_token, other_nonce = new_session("s" * 40, 120, "user", now=1000)
        self.assertIsNotNone(other_token)
        self.assertNotEqual(csrf, csrf_token("s" * 40, other_nonce))


if __name__ == "__main__":
    unittest.main()
