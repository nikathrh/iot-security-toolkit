import smtplib, ssl

EMAIL = "nikathirahbatrisyia@gmail.com"
PASS = "your16charapppassword"  # no spaces

context = ssl.create_default_context()
with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context) as server:
    server.login(EMAIL, PASS)
    print("✅ Login successful!")
