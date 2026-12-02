import unittest

from pydantic import ValidationError

from auth.reset_code import (
    generate_reset_code,
    hash_reset_code,
    verify_reset_code,
)
from schemas.user import ResetPasswordWithCode


class ResetCodeTests(unittest.TestCase):
    def test_generated_code_is_six_digits(self):
        self.assertRegex(generate_reset_code(), r"^\d{6}$")

    def test_hash_verifies_code_without_storing_plaintext(self):
        code = generate_reset_code()
        stored_hash = hash_reset_code(
            "User@example.com",
            code,
            "test-secret",
        )

        self.assertNotEqual(stored_hash, code)
        self.assertTrue(
            verify_reset_code(
                "user@example.com",
                code,
                "test-secret",
                stored_hash,
            )
        )
        self.assertFalse(
            verify_reset_code(
                "user@example.com",
                "000000" if code != "000000" else "000001",
                "test-secret",
                stored_hash,
            )
        )

    def test_reset_request_requires_six_digit_code(self):
        valid = {
            "email": "user@example.com",
            "code": "003814",
            "new_password": "StrongPass1!",
        }
        self.assertEqual(ResetPasswordWithCode(**valid).code, "003814")

        invalid = {**valid, "code": "3814"}
        with self.assertRaises(ValidationError):
            ResetPasswordWithCode(**invalid)


if __name__ == "__main__":
    unittest.main()
