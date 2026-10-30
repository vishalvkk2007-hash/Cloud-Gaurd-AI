from datetime import datetime, timedelta, timezone
import os
from dotenv import load_dotenv
from jose import jwt

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY") or os.getenv("JWT_SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM", "HS256")
DEFAULT_EXPIRE_MINUTES = 60


def get_access_token_expire_minutes() -> int:
    """
    Retrieve access token expiration in minutes from environment,
    preserving the 60-minute default and backward compatibility.
    """
    raw_val = os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES")
    if raw_val is not None and str(raw_val).strip():
        try:
            val = int(str(raw_val).strip())
            if val > 0:
                return val
        except (ValueError, TypeError):
            pass
    return DEFAULT_EXPIRE_MINUTES


def create_access_token(data: dict, expires_delta: timedelta = None) -> str:
    """
    Create a signed JWT access token with timezone-aware UTC expiration.
    Respects ACCESS_TOKEN_EXPIRE_MINUTES configuration or optional expires_delta.
    """
    to_encode = data.copy()

    now = datetime.now(timezone.utc)
    if expires_delta is not None:
        expire = now + expires_delta
    else:
        expire_minutes = get_access_token_expire_minutes()
        expire = now + timedelta(minutes=expire_minutes)

    to_encode.update({"exp": expire})

    if not SECRET_KEY:
        raise RuntimeError("JWT SECRET_KEY is not configured in environment")

    token = jwt.encode(
        to_encode,
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return token