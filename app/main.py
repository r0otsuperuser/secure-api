import base64
from uuid import UUID

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select

from app.core.limits import (
    MAX_CIPHERTEXT_B64_CHARS,
    MAX_CIPHERTEXT_BYTES,
    NONCE_SIZE,
    SECRETBOX_MAC_BYTES,
)
from app.deps import CurrentUser, DbSession
from app.models import VaultItem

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
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    nonce: str
    ciphertext: str
    version: int


@app.post("/vault/items", status_code=201, response_model=VaultItemOut)
def create_item(item: VaultItemIn, db: DbSession, current_user: CurrentUser):
    new_item = VaultItem(owner_id=current_user.id, nonce=item.nonce, ciphertext=item.ciphertext)
    db.add(new_item)
    db.commit()
    db.refresh(new_item)

    return new_item


@app.get("/vault/items", response_model=list[VaultItemOut])
def list_items(db: DbSession, current_user: CurrentUser):
    stmt = (
        select(VaultItem)
        .where(VaultItem.owner_id == current_user.id)
        .order_by(VaultItem.updated_at)
    )
    return db.scalars(stmt).all()


@app.get("/vault/items/{item_id}", response_model=VaultItemOut)
def get_item(item_id: UUID, db: DbSession, current_user: CurrentUser):
    stmt = select(VaultItem).where(VaultItem.id == item_id, VaultItem.owner_id == current_user.id)
    item = db.scalars(stmt).first()

    if item is None:
        raise HTTPException(status_code=404, detail="Not found")

    return item
