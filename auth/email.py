from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import parseaddr
import json
import os
import smtplib
import ssl
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


DEFAULT_FRONTEND_URL = "https://task-manager-frontend-drab-six.vercel.app"
BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"


@dataclass(frozen=True)
class EmailSettings:
    sender: str
    frontend_url: str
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

    frontend_url = (
        os.getenv("FRONTEND_URL") or DEFAULT_FRONTEND_URL
    ).rstrip("/")
    if not frontend_url.startswith(("https://", "http://")):
        raise ValueError("FRONTEND_URL doit être une URL HTTP ou HTTPS.")

    brevo_api_key = os.getenv("BREVO_API_KEY")
    if brevo_api_key:
        if not parseaddr(sender)[1]:
            raise ValueError("SMTP_FROM doit contenir une adresse email valide.")
        return EmailSettings(
            sender=sender,
            frontend_url=frontend_url,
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
        frontend_url=frontend_url,
        smtp_host=required["SMTP_HOST"],
        smtp_port=port,
        smtp_username=required["SMTP_USERNAME"],
        smtp_password=required["SMTP_PASSWORD"],
    )


def send_password_reset_email(
    recipient: str,
    reset_url: str,
    settings: EmailSettings,
) -> None:
    body = (
        "Tu as demandé à réinitialiser ton mot de passe Task Manager.\n\n"
        f"Ouvre ce lien dans les 30 prochaines minutes :\n{reset_url}\n\n"
        "Si tu n'es pas à l'origine de cette demande, ignore cet email."
    )

    if settings.brevo_api_key:
        _send_with_brevo_api(recipient, body, settings)
        return

    _send_with_smtp(recipient, body, settings)


def _send_with_brevo_api(
    recipient: str,
    body: str,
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
        "textContent": body,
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
    body: str,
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
    message.set_content(body)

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
