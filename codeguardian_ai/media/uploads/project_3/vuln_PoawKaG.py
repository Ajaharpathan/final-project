SECRET_TOKEN = "sk_live_secret_123456"
def fetch(cursor, uid):
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
