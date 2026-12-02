from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import parseaddr
import json
import os
import smtplib
import ssl
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"


@dataclass(frozen=True)
class EmailSettings:
    sender: str
    brevo_api_key: str | None = None
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None


class EmailDeliveryError(OSError):
    pass


def get_email_settings() -> EmailSettings:
    sender = os.getenv("SMTP_FROM")
    if not sender:
        raise ValueError("SMTP_FROM est requis.")

    brevo_api_key = os.getenv("BREVO_API_KEY")
    if brevo_api_key:
        if not parseaddr(sender)[1]:
            raise ValueError("SMTP_FROM doit contenir une adresse email valide.")
        return EmailSettings(
            sender=sender,
            brevo_api_key=brevo_api_key,
        )

    required = {
        "SMTP_HOST": os.getenv("SMTP_HOST"),
        "SMTP_USERNAME": os.getenv("SMTP_USERNAME"),
        "SMTP_PASSWORD": os.getenv("SMTP_PASSWORD"),
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        raise ValueError(
            "Configuration email manquante sur le serveur : "
            + ", ".join(missing)
        )

    try:
        port = int(os.getenv("SMTP_PORT", "587"))
    except ValueError as exc:
        raise ValueError("SMTP_PORT doit être un nombre.") from exc

    if not 1 <= port <= 65535:
        raise ValueError("SMTP_PORT doit être compris entre 1 et 65535.")

    return EmailSettings(
        sender=sender,
        smtp_host=required["SMTP_HOST"],
        smtp_port=port,
        smtp_username=required["SMTP_USERNAME"],
        smtp_password=required["SMTP_PASSWORD"],
    )


def send_password_reset_email(
    recipient: str,
    reset_code: str,
    settings: EmailSettings,
) -> None:
    text_content, html_content = _password_reset_content(reset_code)

    if settings.brevo_api_key:
        _send_with_brevo_api(
            recipient,
            text_content,
            html_content,
            settings,
        )
        return

    _send_with_smtp(recipient, text_content, html_content, settings)


def _password_reset_content(reset_code: str) -> tuple[str, str]:
    text_content = (
        "Tu as demandé à réinitialiser ton mot de passe Task Manager.\n\n"
        f"Ton code de vérification est : {reset_code}\n\n"
        "Ce code expire dans 1 heure et ne peut être utilisé qu'une seule fois. "
        "Ne le partage avec personne.\n\n"
        "Si tu n'es pas à l'origine de cette demande, ignore cet email."
    )
    html_content = f"""\
<!doctype html>
<html lang="fr">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Code de réinitialisation Task Manager</title>
  </head>
  <body style="margin:0;background:#f3f4f8;font-family:Arial,Helvetica,sans-serif;color:#172033;">
    <div style="display:none;max-height:0;overflow:hidden;opacity:0;">
      Voici ton code de sécurité Task Manager, valable pendant une heure.
    </div>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f3f4f8;padding:32px 12px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background:#ffffff;border:1px solid #e8eaf1;border-radius:20px;overflow:hidden;">
            <tr>
              <td style="padding:28px 36px;background:#6324dc;background-image:linear-gradient(120deg,#7c3aed,#4f46e5);color:#ffffff;">
                <p style="margin:0;font-size:13px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase;">Task Manager</p>
                <h1 style="margin:18px 0 0;font-size:25px;line-height:1.25;">Réinitialisation du mot de passe</h1>
              </td>
            </tr>
            <tr>
              <td style="padding:34px 36px 30px;">
                <p style="margin:0 0 14px;font-size:16px;line-height:1.6;">Bonjour,</p>
                <p style="margin:0 0 24px;font-size:15px;line-height:1.7;color:#4b5565;">
                  Tu as demandé à modifier le mot de passe de ton compte. Saisis ce code sur la page où tu as demandé la réinitialisation :
                </p>
                <div style="padding:20px 12px;border:1px solid #e5ddff;border-radius:14px;background:#f7f4ff;text-align:center;">
                  <span style="font-size:34px;font-weight:700;letter-spacing:10px;color:#5b21b6;">{reset_code}</span>
                </div>
                <p style="margin:22px 0 0;font-size:14px;line-height:1.7;color:#4b5565;">
                  Ce code expire dans <strong>1 heure</strong> et ne fonctionne qu'une fois. Pour ta sécurité, ne le communique à personne.
                </p>
                <p style="margin:20px 0 0;font-size:13px;line-height:1.6;color:#6b7280;">
                  Si tu n'es pas à l'origine de cette demande, tu peux ignorer cet email. Ton mot de passe ne changera pas sans ce code.
                </p>
              </td>
            </tr>
            <tr>
              <td style="padding:18px 36px;border-top:1px solid #edf0f5;font-size:12px;line-height:1.6;color:#8991a1;">
                Message automatique de Task Manager · Merci de ne pas répondre à cet email.
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>
"""
    return text_content, html_content


def _send_with_brevo_api(
    recipient: str,
    text_content: str,
    html_content: str,
    settings: EmailSettings,
) -> None:
    sender_name, sender_email = parseaddr(settings.sender)
    sender = {"email": sender_email}
    if sender_name:
        sender["name"] = sender_name

    payload = {
        "sender": sender,
        "to": [{"email": recipient}],
        "subject": "Réinitialisation de ton mot de passe",
        "textContent": text_content,
        "htmlContent": html_content,
    }
    request = Request(
        BREVO_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "accept": "application/json",
            "api-key": settings.brevo_api_key,
            "content-type": "application/json",
        },
        method="POST",
    )

    try:
        with urlopen(request, timeout=20) as response:
            if not 200 <= response.status < 300:
                raise EmailDeliveryError(
                    f"Brevo a répondu avec le statut HTTP {response.status}."
                )
    except HTTPError as exc:
        status_code = exc.code
        exc.close()
        raise EmailDeliveryError(
            f"Brevo a refusé la demande (HTTP {status_code})."
        ) from exc
    except (TimeoutError, URLError) as exc:
        raise EmailDeliveryError(
            "Impossible de joindre l'API transactionnelle de Brevo."
        ) from exc


def _send_with_smtp(
    recipient: str,
    text_content: str,
    html_content: str,
    settings: EmailSettings,
) -> None:
    if not all(
        (
            settings.smtp_host,
            settings.smtp_username,
            settings.smtp_password,
        )
    ):
        raise ValueError("La configuration SMTP est incomplète.")

    message = EmailMessage()
    message["Subject"] = "Réinitialisation de ton mot de passe"
    message["From"] = settings.sender
    message["To"] = recipient
    message.set_content(text_content)
    message.add_alternative(html_content, subtype="html")

    tls_context = ssl.create_default_context()
    if settings.smtp_port == 465:
        with smtplib.SMTP_SSL(
            settings.smtp_host,
            settings.smtp_port,
            timeout=20,
            context=tls_context,
        ) as server:
            server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(message)
        return

    with smtplib.SMTP(
        settings.smtp_host,
        settings.smtp_port,
        timeout=20,
    ) as server:
        server.ehlo()
        server.starttls(context=tls_context)
        server.ehlo()
        server.login(settings.smtp_username, settings.smtp_password)
        server.send_message(message)
