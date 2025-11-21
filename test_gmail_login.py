import smtplib, ssl

email = "nikathirahbatrisyia@gmail.com"
password = "aywcfqdjxjggbpuf"  # your 16-character app password

print("🔍 Trying to log in as:", email)

context = ssl.create_default_context()
try:
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context) as server:
        server.set_debuglevel(1)  # show Gmail connection logs
        server.login(email, password)
        print("\n✅ SUCCESS: Gmail login worked! You can now send emails.")
except smtplib.SMTPAuthenticationError as e:
    print("\n❌ Authentication failed:", e.smtp_error.decode())
except Exception as e:
    print("\n❌ Other error:", e)
