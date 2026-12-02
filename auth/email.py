from dataclasses import dataclass
from email.message import EmailMessage
import os
import smtplib
import ssl


DEFAULT_FRONTEND_URL = "https://task-manager-frontend-drab-six.vercel.app"


@dataclass(frozen=True)
class SMTPSettings:
    host: str
    port: int
    username: str
    password: str
    sender: str
    frontend_url: str


def get_smtp_settings() -> SMTPSettings:
    required = {
        "SMTP_HOST": os.getenv("SMTP_HOST"),
        "SMTP_USERNAME": os.getenv("SMTP_USERNAME"),
        "SMTP_PASSWORD": os.getenv("SMTP_PASSWORD"),
        "SMTP_FROM": os.getenv("SMTP_FROM"),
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

    frontend_url = (
        os.getenv("FRONTEND_URL") or DEFAULT_FRONTEND_URL
    ).rstrip("/")
    if not frontend_url.startswith(("https://", "http://")):
        raise ValueError("FRONTEND_URL doit être une URL HTTP ou HTTPS.")

    return SMTPSettings(
        host=required["SMTP_HOST"],
        port=port,
        username=required["SMTP_USERNAME"],
        password=required["SMTP_PASSWORD"],
        sender=required["SMTP_FROM"],
        frontend_url=frontend_url,
    )


def send_password_reset_email(
    recipient: str,
    reset_url: str,
    settings: SMTPSettings,
) -> None:
    message = EmailMessage()
    message["Subject"] = "Réinitialisation de ton mot de passe"
    message["From"] = settings.sender
    message["To"] = recipient
    message.set_content(
        "Tu as demandé à réinitialiser ton mot de passe Task Manager.\n\n"
        f"Ouvre ce lien dans les 30 prochaines minutes :\n{reset_url}\n\n"
        "Si tu n'es pas à l'origine de cette demande, ignore cet email."
    )

    tls_context = ssl.create_default_context()
    if settings.port == 465:
        with smtplib.SMTP_SSL(
            settings.host,
            settings.port,
            timeout=20,
            context=tls_context,
        ) as server:
            server.login(settings.username, settings.password)
            server.send_message(message)
        return

    with smtplib.SMTP(settings.host, settings.port, timeout=20) as server:
        server.ehlo()
        server.starttls(context=tls_context)
        server.ehlo()
        server.login(settings.username, settings.password)
        server.send_message(message)
