# SECURE VERSION — All vulnerabilities fixed
# CodeAlpha Task 3 — Author: Ahmed Rufai Umar

import sqlite3, subprocess, os, hashlib, secrets

# FIX 1: Read secret from environment variable, never hardcode
SECRET_KEY = os.environ.get("SECRET_KEY", "dev_fallback_only")

# FIX 2: Parameterized query completely prevents SQL Injection
def get_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cursor.fetchall()

# FIX 3: SHA-256 with random salt — far stronger than MD5
def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.sha256((salt + password).encode()).hexdigest()
    return salt + ":" + hashed

def verify_password(stored, password):
    salt, hashed = stored.split(":")
    return hashlib.sha256((salt + password).encode()).hexdigest() == hashed

# FIX 4: Whitelist allowed hosts — user input never touches os.system
def ping_host(hostname):
    allowed = ["localhost", "8.8.8.8", "192.168.1.1"]
    if hostname not in allowed:
        raise ValueError("Host not permitted")
    subprocess.run(["ping", hostname])

# FIX 5: shell=False, command passed as a list
def run_report(name):
    if not name.isalnum():
        raise ValueError("Invalid report name")
    subprocess.run(["report.exe", name])

# FIX 6: Catch specific exceptions only
def login(username, password):
    try:
        users = get_user(username)
        for user in users:
            if verify_password(user[2], password):
                return True
        return False
    except sqlite3.Error as e:
        print(f"Database error: {e}")
        return False
    except ValueError as e:
        print(f"Input error: {e}")
        return False