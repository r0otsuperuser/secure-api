import base64
import os

import pytest
from fastapi.testclient import TestClient

from app.main import MAX_CIPHERTEXT_BYTES, NONCE_SIZE, app, fake_db


def b64_random(size: int) -> str:
    return base64.b64encode(os.urandom(size)).decode()


def b64_fixed(size: int) -> str:
    return base64.b64encode(b"n" * size).decode()


@pytest.fixture
def client():
    fake_db.clear()
    with TestClient(app) as test_client:
        yield test_client
    fake_db.clear()


@pytest.fixture
def valid_payload() -> dict:
    return {"nonce": b64_random(NONCE_SIZE), "ciphertext": b64_random(64)}


# --- Funcionamento básico ---


def test_health(client: TestClient):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_create_and_get_item(client: TestClient, valid_payload: dict):
    create_response = client.post("/vault/items", json=valid_payload)

    assert create_response.status_code == 201
    created = create_response.json()
    assert created["nonce"] == valid_payload["nonce"]
    assert created["ciphertext"] == valid_payload["ciphertext"]
    assert created["version"] == 1

    get_response = client.get(f"/vault/items/{created['id']}")

    assert get_response.status_code == 200
    assert get_response.json() == created


def test_list_items(client: TestClient, valid_payload: dict):
    created = client.post("/vault/items", json=valid_payload).json()

    response = client.get("/vault/items")

    assert response.status_code == 200
    assert response.json() == [created]


def test_get_missing_item_returns_not_found(client: TestClient):
    response = client.get("/vault/items/00000000-0000-0000-0000-000000000000")

    assert response.status_code == 404
    assert response.json() == {"detail": "Not found"}


# --- Validação de entrada ---


@pytest.mark.parametrize(
    "bad_nonce",
    [
        pytest.param(b64_fixed(NONCE_SIZE - 1), id="23-bytes"),
        pytest.param(b64_fixed(NONCE_SIZE + 1), id="25-bytes"),
        pytest.param("not-valid-base64%%%", id="invalid-base64"),
    ],
)
def test_rejects_invalid_nonce(client: TestClient, valid_payload: dict, bad_nonce: str):
    payload = {**valid_payload, "nonce": bad_nonce}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


@pytest.mark.parametrize(
    "bad_ciphertext",
    [
        pytest.param("", id="empty"),
        pytest.param("not-valid-base64%%%", id="invalid-base64"),
    ],
)
def test_rejects_empty_or_invalid_ciphertext(
    client: TestClient, valid_payload: dict, bad_ciphertext: str
):
    payload = {**valid_payload, "ciphertext": bad_ciphertext}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_ciphertext_larger_than_limit(client: TestClient, valid_payload: dict):
    # Passa no max_length da string, mas excede o limite em bytes.
    payload = {**valid_payload, "ciphertext": b64_random(MAX_CIPHERTEXT_BYTES + 1)}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_oversized_string_before_decoding(client: TestClient, valid_payload: dict):
    # Barrado pelo max_length, sem gastar tempo decodificando base64.
    payload = {**valid_payload, "ciphertext": "A" * 7000}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_missing_fields(client: TestClient):
    response = client.post("/vault/items", json={})

    assert response.status_code == 422


# --- Segurança: mass assignment e identificadores ---


def test_client_cannot_set_version(client: TestClient, valid_payload: dict):
    payload = {**valid_payload, "version": 999}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 201
    assert response.json()["version"] == 1


def test_client_cannot_set_id(client: TestClient, valid_payload: dict):
    forced_id = "11111111-1111-1111-1111-111111111111"
    payload = {**valid_payload, "id": forced_id}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 201
    assert response.json()["id"] != forced_id


@pytest.mark.parametrize("bad_id", ["1", "abc", "not-a-uuid"])
def test_non_uuid_item_id_is_rejected(client: TestClient, bad_id: str):
    response = client.get(f"/vault/items/{bad_id}")

    assert response.status_code == 422
