import base64
import os

import pytest
from fastapi.testclient import TestClient

from app.core.limits import (
    MAX_CIPHERTEXT_B64_CHARS,
    MAX_CIPHERTEXT_BYTES,
    NONCE_SIZE,
    SECRETBOX_MAC_BYTES,
)


def b64_random(size: int) -> str:
    """Gera `size` bytes aleatórios em base64. Simula um nonce/ciphertext real."""
    return base64.b64encode(os.urandom(size)).decode()


def b64_fixed(size: int) -> str:
    """Gera `size` bytes fixos em base64. Útil quando o tamanho exato é o que se testa."""
    return base64.b64encode(b"n" * size).decode()


@pytest.fixture
def valid_payload() -> dict:
    return {"nonce": b64_random(NONCE_SIZE), "ciphertext": b64_random(64)}


# --- Autenticação: a API deve falhar FECHADA ---


def test_health(client: TestClient):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.parametrize(
    ("method", "path"),
    [
        pytest.param("GET", "/vault/items", id="list"),
        pytest.param("POST", "/vault/items", id="create"),
        pytest.param("GET", "/vault/items/00000000-0000-0000-0000-000000000000", id="get"),
    ],
)
def test_vault_routes_require_authentication(
    client: TestClient, valid_payload: dict, method: str, path: str
):
    body = valid_payload if method == "POST" else None

    response = client.request(method, path, json=body)

    assert response.status_code == 401


# --- Funcionamento básico (autenticado como A) ---


def test_create_and_get_item(client_a: TestClient, valid_payload: dict):
    create_response = client_a.post("/vault/items", json=valid_payload)

    assert create_response.status_code == 201
    created = create_response.json()
    assert created["nonce"] == valid_payload["nonce"]
    assert created["ciphertext"] == valid_payload["ciphertext"]
    assert created["version"] == 1

    get_response = client_a.get(f"/vault/items/{created['id']}")

    assert get_response.status_code == 200
    assert get_response.json() == created


def test_list_items(client_a: TestClient, valid_payload: dict):
    created = client_a.post("/vault/items", json=valid_payload).json()

    response = client_a.get("/vault/items")

    assert response.status_code == 200
    assert response.json() == [created]


def test_get_missing_item_returns_not_found(client_a: TestClient):
    response = client_a.get("/vault/items/00000000-0000-0000-0000-000000000000")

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
def test_rejects_invalid_nonce(client_a: TestClient, valid_payload: dict, bad_nonce: str):
    payload = {**valid_payload, "nonce": bad_nonce}

    response = client_a.post("/vault/items", json=payload)

    assert response.status_code == 422


@pytest.mark.parametrize(
    "bad_ciphertext",
    [
        pytest.param("", id="empty"),
        pytest.param("not-valid-base64%%%", id="invalid-base64"),
        pytest.param(b64_fixed(SECRETBOX_MAC_BYTES), id="mac-only"),
    ],
)
def test_rejects_empty_or_invalid_ciphertext(
    client_a: TestClient, valid_payload: dict, bad_ciphertext: str
):
    payload = {**valid_payload, "ciphertext": bad_ciphertext}

    response = client_a.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_ciphertext_larger_than_limit(client_a: TestClient, valid_payload: dict):
    payload = {**valid_payload, "ciphertext": b64_random(MAX_CIPHERTEXT_BYTES + 1)}

    response = client_a.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_oversized_string_before_decoding(client_a: TestClient, valid_payload: dict):
    payload = {**valid_payload, "ciphertext": "A" * (MAX_CIPHERTEXT_B64_CHARS + 4)}

    response = client_a.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_missing_fields(client_a: TestClient):
    response = client_a.post("/vault/items", json={})

    assert response.status_code == 422


def test_accepts_largest_record_the_cli_can_produce(client_a: TestClient, valid_payload: dict):
    payload = {**valid_payload, "ciphertext": b64_random(MAX_CIPHERTEXT_BYTES)}

    response = client_a.post("/vault/items", json=payload)

    assert response.status_code == 201


# --- Mass assignment: o cliente não manda no que é do servidor ---


def test_client_cannot_set_version(client_a: TestClient, valid_payload: dict):
    payload = {**valid_payload, "version": 999}

    response = client_a.post("/vault/items", json=payload)

    assert response.status_code == 201
    assert response.json()["version"] == 1


def test_client_cannot_set_id(client_a: TestClient, valid_payload: dict):
    forced_id = "11111111-1111-1111-1111-111111111111"
    payload = {**valid_payload, "id": forced_id}

    response = client_a.post("/vault/items", json=payload)

    assert response.status_code == 201
    assert response.json()["id"] != forced_id


@pytest.mark.parametrize("bad_id", ["1", "abc", "not-a-uuid"])
def test_non_uuid_item_id_is_rejected(client_a: TestClient, bad_id: str):
    response = client_a.get(f"/vault/items/{bad_id}")

    assert response.status_code == 422


# --- Isolamento entre usuários (a defesa contra IDOR) ---


def test_user_cannot_read_other_users_item(
    client: TestClient, login_as, user_a, user_b, valid_payload: dict
):
    login_as(user_a)
    created = client.post("/vault/items", json=valid_payload).json()

    login_as(user_b)
    response = client.get(f"/vault/items/{created['id']}")

    assert response.status_code == 404
    assert response.json() == {"detail": "Not found"}

    login_as(user_a)
    assert client.get(f"/vault/items/{created['id']}").status_code == 200


def test_user_cannot_see_other_users_items_in_list(
    client: TestClient, login_as, user_a, user_b, valid_payload: dict
):
    login_as(user_a)
    client.post("/vault/items", json=valid_payload)

    login_as(user_b)
    response = client.get("/vault/items")

    assert response.status_code == 200
    assert response.json() == []


def test_client_cannot_set_owner_id(
    client: TestClient, login_as, user_a, user_b, valid_payload: dict
):
    login_as(user_a)
    payload = {**valid_payload, "owner_id": str(user_b)}
    response = client.post("/vault/items", json=payload)
    assert response.status_code == 201
    item_id = response.json()["id"]

    login_as(user_b)
    assert client.get("/vault/items").json() == []

    login_as(user_a)
    assert client.get(f"/vault/items/{item_id}").status_code == 200
