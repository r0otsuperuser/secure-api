import os
import uuid
from typing import Annotated

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

# O pytest carrega este arquivo ANTES dos testes. O ambiente PRECISA ser
# definido antes de importar qualquer módulo de `app`, porque app.core.config
# lê as variáveis no momento do import.
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["JWT_SECRET"] = "valor-apenas-para-testes-" + "x" * 32

from app.db import Base, SessionLocal, engine, get_db  # noqa: E402
from app.deps import get_current_user  # noqa: E402
from app.main import app  # noqa: E402
from app.models import User  # noqa: E402


@pytest.fixture
def db_session():
    """Banco limpo para cada teste: cria as tabelas, entrega a sessão, apaga tudo."""
    Base.metadata.create_all(engine)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)


def _create_user(session: Session, email: str) -> uuid.UUID:
    user = User(
        email=email,
        auth_hash="hash-falso",
        kdf_salt="salt-falso",
        kdf_alg="argon2id13",
        opslimit=3,
        memlimit=268435456,
    )
    session.add(user)
    session.commit()
    return user.id


@pytest.fixture
def user_a(db_session: Session) -> uuid.UUID:
    return _create_user(db_session, "a@example.com")


@pytest.fixture
def user_b(db_session: Session) -> uuid.UUID:
    return _create_user(db_session, "b@example.com")


@pytest.fixture
def client(db_session: Session):
    """Cliente HTTP de teste. Depende de db_session para as tabelas já existirem."""
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def login_as():
    """Devolve uma função que faz as próximas requisições serem de um usuário."""

    def _login_as(user_id: uuid.UUID) -> None:
        def _current_user(db: Annotated[Session, Depends(get_db)]) -> User | None:
            return db.get(User, user_id)

        app.dependency_overrides[get_current_user] = _current_user

    return _login_as


@pytest.fixture
def client_a(client: TestClient, login_as, user_a: uuid.UUID) -> TestClient:
    """Atalho: cliente já autenticado como o usuário A."""
    login_as(user_a)
    return client
