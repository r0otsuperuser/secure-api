from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.encoding import decode_b64
from app.core.limits import (
    ALLOWED_KDF_ALGS,
    AUTH_KEY_SIZE,
    KDF_MAX_MEMLIMIT,
    KDF_MAX_OPSLIMIT,
    KDF_MIN_MEMLIMIT,
    KDF_MIN_OPSLIMIT,
    KDF_SALT_SIZE,
)


class RegisterIn(BaseModel):
    email: EmailStr
    auth_key: str = Field(max_length=64)
    kdf_salt: str = Field(max_length=64)
    kdf_alg: str = Field(max_length=32)
    opslimit: int = Field(ge=KDF_MIN_OPSLIMIT, le=KDF_MAX_OPSLIMIT)
    memlimit: int = Field(ge=KDF_MIN_MEMLIMIT, le=KDF_MAX_MEMLIMIT)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.lower()

    @field_validator("auth_key")
    @classmethod
    def check_auth_key(cls, value: str) -> str:
        if len(decode_b64(value)) != AUTH_KEY_SIZE:
            raise ValueError(f"auth_key must be {AUTH_KEY_SIZE} bytes")

        return value

    @field_validator("kdf_salt")
    @classmethod
    def check_kdf_salt(cls, value: str) -> str:
        if len(decode_b64(value)) != KDF_SALT_SIZE:
            raise ValueError(f"kdf_salt must be {KDF_SALT_SIZE} bytes")

        return value

    @field_validator("kdf_alg")
    @classmethod
    def check_kdf_alg(cls, value: str) -> str:
        if value not in ALLOWED_KDF_ALGS:
            raise ValueError("unsupported kdf_alg")

        return value


class RegisterOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: str
