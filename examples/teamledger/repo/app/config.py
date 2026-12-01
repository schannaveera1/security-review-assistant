import os


def load_config():
    return {
        "SECRET_KEY": os.environ.get("SECRET_KEY", "teamledger-dev-secret"),
        "DATABASE": os.environ.get("DATABASE", "teamledger.db"),
        "UPLOAD_DIR": os.environ.get("UPLOAD_DIR", "/var/teamledger/receipts"),
        "LLM_API_URL": os.environ.get("LLM_API_URL", "https://llm.internal.example/v1/chat"),
        "LLM_API_KEY": os.environ.get("LLM_API_KEY", ""),
        "WEBHOOK_SECRET": os.environ.get("WEBHOOK_SECRET", ""),
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SECURE": False,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "APPROVAL_LIMIT": 5000,
    }
