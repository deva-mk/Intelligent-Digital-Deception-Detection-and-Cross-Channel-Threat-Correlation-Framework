from datetime import datetime, timedelta, timezone
import logging
import os
from jose import jwt
from passlib.context import CryptContext

logger = logging.getLogger("scamnex.security")

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
_DEFAULT_DEV_SECRET = "development-only-secret"
SECRET_KEY = os.getenv("SECRET_KEY", _DEFAULT_DEV_SECRET)
if SECRET_KEY in (_DEFAULT_DEV_SECRET, "change-this-secret-before-production"):
    if os.getenv("SCAMNEX_ENV", "development").lower() == "production":
        raise RuntimeError("SECRET_KEY must be set to a strong unique value in production.")
    logger.warning("Using default development SECRET_KEY; set SECRET_KEY in .env before deployment.")

ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def create_token(user_id: int) -> str:
    minutes = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
    expires = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    return jwt.encode({"sub": str(user_id), "exp": expires}, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> int:
    payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    return int(payload["sub"])
