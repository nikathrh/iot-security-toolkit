from app.db import engine
import sqlite3

db_path = str(engine.url).replace("sqlite:///", "")
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

cursor.execute("PRAGMA table_info(users);")
print(cursor.fetchall())

conn.close()
