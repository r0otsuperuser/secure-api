import base64
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

from app.core.limits import (
    MAX_CIPHERTEXT_B64_CHARS,
    MAX_CIPHERTEXT_BYTES,
    NONCE_SIZE,
    SECRETBOX_MAC_BYTES,
)

fake_db: dict[UUID, dict] = {}

app = FastAPI(title="Secure API")


@app.get("/health")
def health():
    return {"status": "ok"}


def decode_b64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ValueError("invalid base64") from exc


class VaultItemIn(BaseModel):
    nonce: str = Field(max_length=64)
    ciphertext: str = Field(max_length=MAX_CIPHERTEXT_B64_CHARS)

    @field_validator("nonce")
    @classmethod
    def check_nonce(cls, value: str) -> str:
        if len(decode_b64(value)) != NONCE_SIZE:
            raise ValueError(f"nonce must be {NONCE_SIZE} bytes")

        return value

    @field_validator("ciphertext")
    @classmethod
    def check_ciphertext(cls, value: str) -> str:
        size = len(decode_b64(value))
        if size <= SECRETBOX_MAC_BYTES or size > MAX_CIPHERTEXT_BYTES:
            raise ValueError("ciphertext size out of range")

        return value


class VaultItemOut(BaseModel):
    id: UUID
    nonce: str
    ciphertext: str
    version: int


@app.post("/vault/items", status_code=201, response_model=VaultItemOut)
def create_item(item: VaultItemIn):
    new_item = {
        "id": uuid4(),
        "version": 1,
        **item.model_dump(),
    }

    fake_db[new_item["id"]] = new_item
    return new_item


@app.get("/vault/items", response_model=list[VaultItemOut])
def list_items():
    return list(fake_db.values())


@app.get("/vault/items/{item_id}", response_model=VaultItemOut)
def get_item(item_id: UUID):
    item = fake_db.get(item_id)

    if item is None:
        raise HTTPException(
            status_code=404,
            detail="Not found",
        )

    return item
