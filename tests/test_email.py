import json
import os
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from auth.email import (
    BREVO_API_URL,
    EmailDeliveryError,
    get_email_settings,
    send_password_reset_email,
)

class EmailSettingsTests(unittest.TestCase):
    @patch.dict(
        os.environ,
        {
            "BREVO_API_KEY": "test-api-key",
            "SMTP_FROM": "Task Manager <sender@example.com>",
        },
        clear=True,
    )
    def test_brevo_api_key_does_not_require_smtp_settings(self):
        settings = get_email_settings()

        self.assertEqual(settings.brevo_api_key, "test-api-key")
        self.assertEqual(settings.sender, "Task Manager <sender@example.com>")
        self.assertIsNone(settings.smtp_host)


class BrevoEmailTests(unittest.TestCase):
    @patch.dict(
        os.environ,
        {
            "BREVO_API_KEY": "test-api-key",
            "SMTP_FROM": "Task Manager <sender@example.com>",
        },
        clear=True,
    )
    @patch("auth.email.urlopen")
    def test_sends_password_reset_via_brevo_https_api(self, urlopen):
        response = MagicMock()
        response.status = 201
        response.__enter__.return_value = response
        urlopen.return_value = response
        settings = get_email_settings()
        reset_code = "003814"

        send_password_reset_email("user@example.com", reset_code, settings)

        request = urlopen.call_args.args[0]
        payload = json.loads(request.data)
        headers = {
            name.lower(): value for name, value in request.header_items()
        }

        self.assertEqual(request.full_url, BREVO_API_URL)
        self.assertEqual(headers["api-key"], "test-api-key")
        self.assertEqual(payload["sender"], {
            "name": "Task Manager",
            "email": "sender@example.com",
        })
        self.assertEqual(payload["to"], [{"email": "user@example.com"}])
        self.assertIn(reset_code, payload["textContent"])
        self.assertIn(reset_code, payload["htmlContent"])
        self.assertIn("1 heure", payload["htmlContent"])
        self.assertNotIn("/reset-password?", payload["htmlContent"])
        urlopen.assert_called_once_with(request, timeout=20)

    @patch.dict(
        os.environ,
        {
            "BREVO_API_KEY": "test-api-key",
            "SMTP_FROM": "sender@example.com",
        },
        clear=True,
    )
    @patch("auth.email.urlopen")
    def test_reports_brevo_api_rejection_without_exposing_key(self, urlopen):
        urlopen.side_effect = HTTPError(
            BREVO_API_URL, 401, "Unauthorized", {}, None
        )
        settings = get_email_settings()

        with self.assertRaisesRegex(EmailDeliveryError, "HTTP 401") as error:
            send_password_reset_email(
                "user@example.com",
                "003814",
                settings,
            )

        self.assertNotIn("test-api-key", str(error.exception))


if __name__ == "__main__":
    unittest.main()
