import smtplib, ssl

email = "nikathirahbatrisyia@gmail.com"
password = "aywcfqdjxjggbpuf"

context = ssl.create_default_context()
try:
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context) as server:
        server.login(email, password)
        print("✅ Login successful!")
except Exception as e:
    print("❌ Login failed:", e)
