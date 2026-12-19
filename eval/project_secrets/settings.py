import os

DB_PASSWORD = "Sup3rS3cret!2024"  # EXPECT: hardcoded-secret
API_TOKEN = "tok_live_9f8a7b6c5d4e3f2a1b"  # EXPECT: hardcoded-secret
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # EXPECT: secret-format
GITHUB = "ghp_abcdefghijklmnopqrstuvwxyz0123456789ABCD"  # EXPECT: secret-format

PASSWORD_FIELD = "password"
TOKEN_URL = "https://example.com/oauth/token"
SECRET_KEY = os.environ.get("SECRET_KEY")
API_KEY = os.getenv("API_KEY", "")
DB_PASSWORD_ENV = "DB_PASSWORD"
PLACEHOLDER_TOKEN = "<your-token-here>"
EMPTY_PASSWORD = ""


def connect(password="hunter2hunter2"):  # EXPECT: hardcoded-secret
    return password


def login(user, password):
    return user, password
