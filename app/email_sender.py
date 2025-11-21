# =============================================
# app/email_sender.py — Real Gmail Verification
# =============================================
import smtplib
import ssl
import random
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


def send_reset_code(receiver_email):
    """Send a 6-digit verification code to the user's Gmail."""
    try:
        # Generate random 6-digit code
        code = str(random.randint(100000, 999999))

        # ✅ Gmail sender configuration
        sender_email = "nikathirahbatrisyia@gmail.com"
        sender_password = "aywcfqdjxjggbpuf"

        # Email content
        subject = "🔐 IoT Security Toolkit - Password Reset Verification Code"
        body = f"""
Dear User,

We received a request to reset your password for your IoT Security Evaluation Toolkit account.

Your verification code is:
👉  {code}

⚠️ This code will expire in 5 minutes for security reasons.
If you did not request this, please ignore this email.

Best regards,
IoT Security Evaluation Toolkit
ShieldScan Cybersecurity System
"""

        # Setup MIME email
        message = MIMEMultipart()
        message["From"] = sender_email
        message["To"] = receiver_email
        message["Subject"] = subject
        message.attach(MIMEText(body, "plain"))

        # Secure connection and send
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context) as server:
            server.login(sender_email, sender_password)
            server.sendmail(sender_email, receiver_email, message.as_string())

        print(f"✅ Verification code sent successfully to {receiver_email}")
        return code

    except Exception as e:
        print(f"❌ Failed to send email: {e}")
        return None
