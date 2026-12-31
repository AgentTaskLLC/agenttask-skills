"""Outgoing mail through the local relay."""
import smtplib
from email.message import EmailMessage


def send_mail(recipient, subject, body):
    message = EmailMessage()
    message["From"] = "shop@example.test"
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)
    with smtplib.SMTP("127.0.0.1") as relay:
        relay.send_message(message)
