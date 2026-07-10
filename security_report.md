# Security Code Review Report
Author: Ahmed Rufai Umar
Date: July 2026
Tool: Bandit Python Static Analyzer

## Summary
6 vulnerabilities were found in vulnerable_app.py.
All have been fixed in secure_app.py.

## Findings

### 1. Hardcoded Credentials — HIGH
Password and secret key stored directly in source code.
Anyone who sees the code can steal the credentials.
Fix: Use os.environ.get() to load secrets from environment variables.

### 2. SQL Injection — HIGH
User input concatenated directly into SQL query string.
Attacker can input ' OR '1'='1 to bypass login completely.
Fix: Use parameterized queries with ? placeholder.

### 3. Weak MD5 Hashing — HIGH
MD5 is a broken algorithm crackable in seconds with modern tools.
Fix: Use SHA-256 with a random salt via the secrets module.

### 4. Command Injection via os.system() — HIGH
Raw user input passed to os.system() allows attacker to run
any command on the machine.
Fix: Whitelist allowed inputs and use subprocess.run() with a list.

### 5. subprocess with shell=True — MEDIUM
Enables shell injection attacks through crafted input strings.
Fix: Use shell=False and pass the command as a list.

### 6. Bare except clause — LOW
Catches every exception including system level ones, hiding real errors.
Fix: Always specify the exact exception type to catch.

## Recommendations
- Run Bandit on all Python code before submitting or deploying
- Never store passwords or keys in source code files
- Always validate user input before using it anywhere in code