from fastapi import APIRouter, HTTPException, status
from sqlalchemy.exc import IntegrityError

from app.core.encoding import decode_b64
from app.core.security import hash_auth_key
from app.deps import DbSession
from app.models import User
from app.schemas.auth import RegisterIn, RegisterOut

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", status_code=status.HTTP_201_CREATED, response_model=RegisterOut)
def register(data: RegisterIn, db: DbSession):
    auth_hash = hash_auth_key(decode_b64(data.auth_key))

    user = User(
        auth_hash=auth_hash,
        opslimit=data.opslimit,
        memlimit=data.memlimit,
        email=data.email,
        kdf_salt=data.kdf_salt,
        kdf_alg=data.kdf_alg,
    )

    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Email already registered") from None

    db.refresh(user)
    return user
