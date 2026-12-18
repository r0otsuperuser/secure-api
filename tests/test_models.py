import uuid

import pytest
from sqlalchemy.exc import IntegrityError

from app.db import Base, SessionLocal, engine
from app.models import User, VaultItem


@pytest.fixture
def db_session():
    Base.metadata.create_all(engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)


def make_user(email: str = "a@example.com") -> User:
    return User(
        email=email,
        auth_hash="hash-falso",
        kdf_salt="salt-falso",
        kdf_alg="argon2id13",
        opslimit=3,
        memlimit=268435456,
    )


def test_user_gets_server_side_defaults(db_session):
    user = make_user()
    db_session.add(user)
    db_session.commit()

    assert user.role == "user"
    assert isinstance(user.id, uuid.UUID)
    assert user.created_at is not None


def test_email_must_be_unique(db_session):
    db_session.add(make_user("a@example.com"))
    db_session.commit()

    db_session.add(make_user("a@example.com"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_item_requires_existing_owner(db_session):
    orphan = VaultItem(owner_id=uuid.uuid4(), nonce="n", ciphertext="c")
    db_session.add(orphan)

    with pytest.raises(IntegrityError):
        db_session.commit()


def test_item_defaults_with_valid_owner(db_session):
    user = make_user()
    db_session.add(user)
    db_session.commit()

    item = VaultItem(owner_id=user.id, nonce="n", ciphertext="c")
    db_session.add(item)
    db_session.commit()

    assert item.version == 1
    assert item.deleted is False
