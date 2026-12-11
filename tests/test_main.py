import base64

import pytest
from fastapi.testclient import TestClient

from app.main import app, fake_db


@pytest.fixture(autouse=True)
def clear_fake_db():
    fake_db.clear()
    yield
    fake_db.clear()


@pytest.fixture
def client():
    return TestClient(app)


def valid_vault_payload() -> dict[str, str]:
    return {
        "nonce": base64.b64encode(b"n" * 24).decode("ascii"),
        "ciphertext": base64.b64encode(b"encrypted vault item").decode("ascii"),
    }


def test_health(client: TestClient):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_create_and_get_item(client: TestClient):
    payload = valid_vault_payload()

    create_response = client.post("/vault/items", json=payload)

    assert create_response.status_code == 201
    created = create_response.json()
    assert created["nonce"] == payload["nonce"]
    assert created["ciphertext"] == payload["ciphertext"]
    assert created["version"] == 1

    get_response = client.get(f"/vault/items/{created['id']}")

    assert get_response.status_code == 200
    assert get_response.json() == created


def test_list_items(client: TestClient):
    payload = valid_vault_payload()
    created = client.post("/vault/items", json=payload).json()

    response = client.get("/vault/items")

    assert response.status_code == 200
    assert response.json() == [created]


def test_get_missing_item_returns_not_found(client: TestClient):
    response = client.get("/vault/items/00000000-0000-0000-0000-000000000000")

    assert response.status_code == 404
    assert response.json() == {"detail": "Not found"}


@pytest.mark.parametrize(
    "nonce",
    [
        base64.b64encode(b"n" * 23).decode("ascii"),
        base64.b64encode(b"n" * 25).decode("ascii"),
        "not-valid-base64%%%",
    ],
)
def test_rejects_invalid_nonce(client: TestClient, nonce: str):
    payload = valid_vault_payload()
    payload["nonce"] = nonce

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


@pytest.mark.parametrize("ciphertext", ["", "not-valid-base64%%%"])
def test_rejects_empty_or_invalid_ciphertext(client: TestClient, ciphertext: str):
    payload = valid_vault_payload()
    payload["ciphertext"] = ciphertext

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_ciphertext_larger_than_limit(client: TestClient):
    payload = valid_vault_payload()
    payload["ciphertext"] = base64.b64encode(b"x" * 4097).decode("ascii")

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422
