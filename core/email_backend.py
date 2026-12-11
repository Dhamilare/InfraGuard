import base64
import logging
from email.utils import parseaddr

import msal
import requests
from django.conf import settings
from django.core.mail.backends.base import BaseEmailBackend

logger = logging.getLogger(__name__)


class MicrosoftGraphEmailBackend(BaseEmailBackend):
    """
    Custom Django EmailBackend using Microsoft Entra ID App Registration
    with Application permission: Mail.Send (Microsoft Graph v1.0).
    """

    def __init__(self, fail_silently=False, **kwargs):
        super().__init__(fail_silently=fail_silently, **kwargs)
        self.tenant_id = getattr(settings, "GRAPH_MAIL_TENANT_ID", "")
        self.client_id = getattr(settings, "GRAPH_MAIL_CLIENT_ID", "")
        self.client_secret = getattr(settings, "GRAPH_MAIL_CLIENT_SECRET", "")
        self.sender_upn = getattr(settings, "GRAPH_MAIL_SENDER", "")
        self.save_to_sent_items = getattr(settings, "GRAPH_MAIL_SAVE_TO_SENT_ITEMS", False)
        self._access_token = None

    def _get_access_token(self):
        if self._access_token:
            return self._access_token

        if not all([self.tenant_id, self.client_id, self.client_secret, self.sender_upn]):
            raise RuntimeError(
                "Microsoft Graph Mail settings are incomplete. "
                "Ensure GRAPH_MAIL_TENANT_ID, GRAPH_MAIL_CLIENT_ID, GRAPH_MAIL_CLIENT_SECRET, and GRAPH_MAIL_SENDER are set."
            )

        authority = f"https://login.microsoftonline.com/{self.tenant_id}"
        app = msal.ConfidentialClientApplication(
            self.client_id,
            authority=authority,
            client_credential=self.client_secret,
        )
        result = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
        if "access_token" not in result:
            raise RuntimeError(result.get("error_description", "Unable to acquire Microsoft Graph Mail token."))

        self._access_token = result["access_token"]
        return self._access_token

    @staticmethod
    def _format_recipients(addresses):
        formatted = []
        for addr in addresses or []:
            display_name, email_addr = parseaddr(addr)
            if email_addr:
                entry = {"emailAddress": {"address": email_addr}}
                if display_name:
                    entry["emailAddress"]["name"] = display_name
                formatted.append(entry)
        return formatted

    @staticmethod
    def _build_body(email_message):
        # Prefer HTML alternative (used by Django Allauth & rich notifications)
        alternatives = getattr(email_message, "alternatives", [])
        for content, mimetype in alternatives:
            if mimetype == "text/html":
                return {"contentType": "HTML", "content": content}

        content_type = "HTML" if getattr(email_message, "content_subtype", "plain") == "html" else "Text"
        return {"contentType": content_type, "content": email_message.body}

    @staticmethod
    def _build_attachments(email_message):
        attachments = []
        for item in getattr(email_message, "attachments", []):
            if isinstance(item, tuple) and len(item) >= 2:
                filename, content = item[0], item[1]
                mimetype = item[2] if len(item) > 2 and item[2] else "application/octet-stream"
                raw_bytes = content.encode("utf-8") if isinstance(content, str) else content
                attachments.append(
                    {
                        "@odata.type": "#microsoft.graph.fileAttachment",
                        "name": filename or "attachment",
                        "contentType": mimetype,
                        "contentBytes": base64.b64encode(raw_bytes).decode("ascii"),
                    }
                )
        return attachments

    def send_messages(self, email_messages):
        if not email_messages:
            return 0

        try:
            token = self._get_access_token()
        except Exception as exc:
            logger.exception("Microsoft Graph Mail authentication failed: %s", exc)
            if not self.fail_silently:
                raise
            return 0

        endpoint = f"https://graph.microsoft.com/v1.0/users/{self.sender_upn}/sendMail"
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }

        sent_count = 0
        for msg in email_messages:
            try:
                message_payload = {
                    "subject": msg.subject,
                    "body": self._build_body(msg),
                    "toRecipients": self._format_recipients(msg.to),
                }

                if msg.cc:
                    message_payload["ccRecipients"] = self._format_recipients(msg.cc)
                if msg.bcc:
                    message_payload["bccRecipients"] = self._format_recipients(msg.bcc)
                if msg.reply_to:
                    message_payload["replyTo"] = self._format_recipients(msg.reply_to)

                attachments = self._build_attachments(msg)
                if attachments:
                    message_payload["attachments"] = attachments

                resp = requests.post(
                    endpoint,
                    headers=headers,
                    json={
                        "message": message_payload,
                        "saveToSentItems": self.save_to_sent_items,
                    },
                    timeout=20,
                )
                if resp.status_code not in (200, 202):
                    raise RuntimeError(f"Graph sendMail error {resp.status_code}: {resp.text[:300]}")

                sent_count += 1
            except Exception as exc:
                logger.exception("Failed sending email via Microsoft Graph: %s", exc)
                if not self.fail_silently:
                    raise

        return sent_count