import base64
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.limits import (
    AUTH_KEY_SIZE,
    KDF_MAX_MEMLIMIT,
    KDF_MIN_MEMLIMIT,
    KDF_MIN_OPSLIMIT,
    KDF_SALT_SIZE,
)
from app.models import User

# As fixtures client e db_session vêm do conftest.py.


def b64_random(size: int) -> str:
    return base64.b64encode(os.urandom(size)).decode()


@pytest.fixture
def register_payload() -> dict:
    # Corpo válido de referência (dados falsos). Os testes de erro partem dele
    # e estragam só um campo por vez.
    return {
        "email": "ana@example.com",
        "auth_key": b64_random(AUTH_KEY_SIZE),
        "kdf_salt": b64_random(KDF_SALT_SIZE),
        "kdf_alg": "argon2id13",
        "opslimit": 3,
        "memlimit": 256 * 1024 * 1024,
    }


def get_user(db_session: Session, email: str) -> User:
    # Lê direto do banco, por outro caminho que não a API: é o que prova o que
    # foi de fato gravado.
    return db_session.scalars(select(User).where(User.email == email)).one()


def test_register_stores_only_a_hash_of_the_auth_key(
    client: TestClient, db_session: Session, register_payload: dict
):
    response = client.post("/auth/register", json=register_payload)

    assert response.status_code == 201
    # A resposta expõe só o necessário: nada de hash, auth_key, role ou salt.
    assert set(response.json()) == {"id", "email"}

    user = get_user(db_session, "ana@example.com")
    # Se o banco vazar, a auth_key não pode estar lá em claro (ela é, na
    # prática, a "senha" do servidor).
    assert user.auth_hash != register_payload["auth_key"]
    assert register_payload["auth_key"] not in user.auth_hash
    assert user.auth_hash.startswith("$argon2id$")


def test_duplicate_email_is_rejected_ignoring_case(client: TestClient, register_payload: dict):
    assert client.post("/auth/register", json=register_payload).status_code == 201

    # Mesmo e-mail com outra capitalização e outra auth_key.
    duplicate = {
        **register_payload,
        "email": "ANA@Example.com",
        "auth_key": b64_random(AUTH_KEY_SIZE),
    }
    response = client.post("/auth/register", json=duplicate)

    assert response.status_code == 409


def test_client_cannot_choose_role(client: TestClient, db_session: Session, register_payload: dict):
    # Escalação de privilégio: o cliente tenta se cadastrar como admin.
    payload = {**register_payload, "role": "admin"}

    response = client.post("/auth/register", json=payload)

    assert response.status_code == 201
    assert get_user(db_session, "ana@example.com").role == "user"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        pytest.param("auth_key", b64_random(AUTH_KEY_SIZE - 1), id="auth-key-too-short"),
        pytest.param("auth_key", "not-valid-base64%%%", id="auth-key-not-base64"),
        pytest.param("kdf_salt", b64_random(KDF_SALT_SIZE - 1), id="salt-too-short"),
        pytest.param("kdf_alg", "md5", id="unknown-algorithm"),
        pytest.param("opslimit", KDF_MIN_OPSLIMIT - 1, id="opslimit-below-floor"),
        pytest.param("memlimit", KDF_MIN_MEMLIMIT - 1, id="memlimit-below-floor"),
        pytest.param("memlimit", KDF_MAX_MEMLIMIT + 1, id="memlimit-above-ceiling"),
        pytest.param("email", "not-an-email", id="invalid-email"),
    ],
)
def test_rejects_invalid_registration_fields(
    client: TestClient, register_payload: dict, field: str, value: object
):
    payload = {**register_payload, field: value}

    response = client.post("/auth/register", json=payload)

    assert response.status_code == 422
