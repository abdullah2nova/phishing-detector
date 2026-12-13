"""Outbound email: one small interface, three adapters.

``none``  No provider. Flows that need email say so honestly (HTTP 503)
          instead of pretending a message went out.
``file``  Development only: each message is written as an .eml file to
          EMAIL_FILE_DIR (git-ignored). Production refuses this adapter.
``smtp``  Standard SMTP with STARTTLS or implicit TLS, via the standard
          library. Point it at your provider's SMTP relay.

Delivery happens off the request thread, so a slow mail server cannot make
"forgot password" respond more slowly for real accounts than for unknown
addresses. Failures are logged by error type only: message bodies contain
one-time links and never reach the logs.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Mapping, Protocol


@dataclass(frozen=True)
class OutgoingEmail:
    to: str
    subject: str
    body: str


class Mailer(Protocol):
    provider: str

    def send(self, sender: str, message: OutgoingEmail) -> None: ...


class FileMailer:
    provider = "file"

    def __init__(self, directory: Path) -> None:
        self._directory = directory

    def send(self, sender: str, message: OutgoingEmail) -> None:
        self._directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")  # sorts in arrival order
        path = self._directory / f"{stamp}-{uuid.uuid4().hex[:8]}.eml"
        path.write_bytes(bytes(_mime(sender, message)))


class SmtpMailer:
    provider = "smtp"

    def __init__(
        self,
        *,
        host: str,
        port: int,
        security: str,
        username: str | None,
        password: str | None,
        timeout: float,
    ) -> None:
        self._host = host
        self._port = port
        self._security = security
        self._username = username
        self._password = password
        self._timeout = timeout

    def send(self, sender: str, message: OutgoingEmail) -> None:
        context = ssl.create_default_context()
        if self._security == "ssl":
            client: smtplib.SMTP = smtplib.SMTP_SSL(self._host, self._port, timeout=self._timeout, context=context)
        else:
            client = smtplib.SMTP(self._host, self._port, timeout=self._timeout)
        with client:
            if self._security == "starttls":
                client.starttls(context=context)
            if self._username:
                client.login(self._username, self._password or "")
            client.send_message(_mime(sender, message))


class MailDispatcher:
    """Queues messages for delivery and keeps the provider details private."""

    def __init__(
        self,
        mailer: Mailer | None,
        *,
        sender: str | None,
        logger: logging.Logger,
        synchronous: bool = False,
    ) -> None:
        self._mailer = mailer
        self._sender = sender or ""
        self._logger = logger
        self._executor = None if synchronous or mailer is None else ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="phishguard-mail"
        )

    @property
    def configured(self) -> bool:
        return self._mailer is not None

    @property
    def provider(self) -> str:
        return self._mailer.provider if self._mailer is not None else "none"

    def dispatch(self, message: OutgoingEmail) -> None:
        if self._mailer is None:
            raise RuntimeError("No email provider is configured.")
        if self._executor is None:
            self._deliver(message)
        else:
            self._executor.submit(self._deliver, message)

    def _deliver(self, message: OutgoingEmail) -> None:
        try:
            self._mailer.send(self._sender, message)  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001 -- delivery problems must never surface the message
            self._logger.error("email_delivery_failed", extra={
                "error_type": type(exc).__name__,
                "email_provider": self.provider,
            })


def create_dispatcher(config: Mapping[str, Any], *, root: Path, logger: logging.Logger) -> MailDispatcher:
    provider = config.get("EMAIL_PROVIDER", "none")
    mailer: Mailer | None
    if provider == "file":
        directory = Path(config.get("EMAIL_FILE_DIR") or "var/mail")
        mailer = FileMailer(directory if directory.is_absolute() else root / directory)
    elif provider == "smtp":
        mailer = SmtpMailer(
            host=config["SMTP_HOST"],
            port=config.get("SMTP_PORT", 587),
            security=config.get("SMTP_SECURITY", "starttls"),
            username=config.get("SMTP_USERNAME"),
            password=config.get("SMTP_PASSWORD"),
            timeout=config.get("SMTP_TIMEOUT", 10.0),
        )
    else:
        mailer = None
    return MailDispatcher(
        mailer,
        sender=config.get("EMAIL_FROM"),
        logger=logger,
        synchronous=bool(config.get("TESTING")),
    )


def _mime(sender: str, message: OutgoingEmail) -> EmailMessage:
    mime = EmailMessage()
    mime["From"] = sender
    mime["To"] = message.to
    mime["Subject"] = message.subject
    mime.set_content(message.body)
    return mime


# -- message templates --------------------------------------------------------------


def password_reset_email(to: str, link: str, *, minutes: int) -> OutgoingEmail:
    return OutgoingEmail(
        to=to,
        subject="Reset your Phishing Guard password",
        body=(
            "Someone (hopefully you) asked to reset the password for this Phishing Guard account.\n\n"
            f"Choose a new password here (the link works once and expires in {minutes} minutes):\n\n"
            f"{link}\n\n"
            "If you didn't ask for this, ignore this email. Your password stays the same.\n"
        ),
    )


def verification_email(to: str, link: str, *, hours: int) -> OutgoingEmail:
    return OutgoingEmail(
        to=to,
        subject="Confirm your email for Phishing Guard",
        body=(
            "Confirm this address to finish setting up your Phishing Guard account:\n\n"
            f"{link}\n\n"
            f"The link works once and expires in {hours} hours. "
            "If you didn't create an account, you can ignore this email.\n"
        ),
    )


def account_exists_email(to: str, sign_in_link: str, reset_link: str) -> OutgoingEmail:
    return OutgoingEmail(
        to=to,
        subject="You already have a Phishing Guard account",
        body=(
            "Someone tried to register a new Phishing Guard account with this email address, "
            "but an account already exists.\n\n"
            f"Sign in: {sign_in_link}\n"
            f"Forgot your password? {reset_link}\n\n"
            "If this wasn't you, no action is needed.\n"
        ),
    )
