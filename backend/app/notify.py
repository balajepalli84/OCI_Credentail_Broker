"""Notifications.

* **Approvers** – published to an OCI Notifications (ONS) topic. The approver
  group's mailboxes (or a distribution list) are subscribed to the topic, so
  the broker never needs the member list.
* **Requester** – the broker publishes to the directory recipient's own ONS
  topic. Deployments configured for per-user SMTP can send through Email Delivery.
* **Events** – every state change is also published to an events topic for
  SIEM / Slack / PagerDuty integrations.

Email and topic notifications direct the recipient to the signed-in portal.
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import secrets
import smtplib
import ssl
from abc import ABC, abstractmethod
from email.message import EmailMessage

from .config import Settings
from .models import AccessRequest, utcnow
from .store import BlobStore

log = logging.getLogger(__name__)


class Notifier(ABC):
    @abstractmethod
    def to_approvers(self, subject: str, text: str) -> None: ...

    @abstractmethod
    def to_user(self, email: str, subject: str, text: str, html_body: str, requester_id: str | None = None) -> None: ...

    @abstractmethod
    def event(self, payload: dict) -> None: ...


class OciNotifier(Notifier):
    def __init__(self, settings: Settings, ons_client, smtp_password: str | None):
        self.s = settings
        self.ons = ons_client
        self.smtp_password = smtp_password

    def _publish(self, topic: str, title: str, body: str) -> None:
        import oci

        if not topic:
            return
        self.ons.publish_message(topic, oci.ons.models.MessageDetails(title=title[:255], body=body[:60000]))

    def to_approvers(self, subject, text):
        self._publish(self.s.approver_topic_ocid, subject, text)

    def to_user(self, email, subject, text, html_body, requester_id=None):
        if self.s.requester_topics:
            topic = None
            for identity in (requester_id, email):
                if identity:
                    key = hashlib.sha256(identity.strip().lower().encode()).hexdigest()
                    topic = self.s.requester_topics.get(key)
                    if topic:
                        break
            if topic:
                self._publish(topic, subject, text)
                return
            if not self.s.smtp_host:
                raise ValueError("No notification route for this requester")
        elif self.s.requester_updates_to_approver_topic:
            self._publish(self.s.approver_topic_ocid, subject, text)
            return
        if not self.s.smtp_host:
            return
        msg = EmailMessage()
        msg["From"] = self.s.email_from
        msg["To"] = email
        msg["Subject"] = subject
        msg.set_content(text)
        msg.add_alternative(html_body, subtype="html")
        ctx = ssl.create_default_context()
        with smtplib.SMTP(self.s.smtp_host, self.s.smtp_port, timeout=15) as smtp:
            smtp.starttls(context=ctx)
            smtp.login(self.s.smtp_username, self.smtp_password or "")
            smtp.send_message(msg)

    def event(self, payload):
        self._publish(self.s.events_topic_ocid, "OCI Credential Broker activity",
                      f"Sign in to review activity in the portal.\n\n{self.s.public_url.rstrip('/')}/")


class DevOutboxNotifier(Notifier):
    """Dev mode: messages land in an outbox shown by the in-app Dev Mailbox."""

    def __init__(self, blobs: BlobStore, approver_list: str = "approvers@example.com (ONS topic)"):
        self.b = blobs
        self.approver_list = approver_list

    def _save(self, kind: str, to: str, subject: str, text: str, html_body: str | None = None):
        ts = utcnow()
        rec = {"kind": kind, "to": to, "subject": subject, "text": text, "html": html_body, "ts": ts.isoformat()}
        self.b.put(f"outbox/{ts:%Y%m%dT%H%M%S}_{secrets.token_hex(4)}.json", json.dumps(rec).encode())
        log.info("[outbox] %s -> %s: %s", kind, to, subject)

    def to_approvers(self, subject, text):
        self._save("ons:approvers", self.approver_list, subject, text)

    def to_user(self, email, subject, text, html_body, requester_id=None):
        self._save("email", email, subject, text, html_body)

    def event(self, payload):
        log.info("[event] %s", json.dumps(payload, default=str))

    def list(self, limit: int = 50) -> list[dict]:
        out = []
        for k in reversed(self.b.list("outbox/")[-limit:]):
            got = self.b.get(k)
            if got:
                out.append(json.loads(got[0]))
        return out


# ── message templates ─────────────────────────────────────────────────────────

def _link(settings: Settings, req: AccessRequest, view: str = "requests") -> str:
    return f"{settings.public_url.rstrip('/')}/#/{view}/{req.id}"


def msg_update(s: Settings, req: AccessRequest) -> tuple[str, str, str]:
    subject = "An OCI access request has an update"
    link = _link(s, req)
    text = f"Sign in to the OCI Credential Broker to review the update.\n\n{link}"
    body = (
        f"<h1>{subject}</h1>"
        "<p>Sign in to the OCI Credential Broker to review the update.</p>"
        f'<p><a href="{html.escape(link, quote=True)}">Open request</a></p>'
    )
    return subject, text, body


def msg_new_request(s: Settings, req: AccessRequest) -> tuple[str, str]:
    return (
        "An OCI access request needs review",
        f"Sign in to the OCI Credential Broker to review the request.\n\n{_link(s, req, 'approvals')}",
    )

