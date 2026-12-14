import base64
import os

import pytest
from fastapi.testclient import TestClient

# Os limites vêm do módulo compartilhado (a mesma fonte usada pela API).
# Se o limite mudar em app/core/limits.py, os testes acompanham sozinhos.
from app.core.limits import (
    MAX_CIPHERTEXT_B64_CHARS,
    MAX_CIPHERTEXT_BYTES,
    NONCE_SIZE,
    SECRETBOX_MAC_BYTES,
)
from app.main import app, fake_db


def b64_random(size: int) -> str:
    """Gera `size` bytes aleatórios em base64. Simula um nonce/ciphertext real."""
    return base64.b64encode(os.urandom(size)).decode()


def b64_fixed(size: int) -> str:
    """Gera `size` bytes fixos em base64. Útil quando o tamanho exato é o que se testa."""
    return base64.b64encode(b"n" * size).decode()


@pytest.fixture
def client():
    # O fake_db é uma variável global: sem limpar, um teste enxergaria os
    # itens criados pelo anterior. Limpamos antes e depois de cada teste.
    fake_db.clear()
    with TestClient(app) as test_client:
        yield test_client
    fake_db.clear()


@pytest.fixture
def valid_payload() -> dict:
    # Corpo válido de referência. Os testes de erro partem dele e trocam só o
    # campo que querem estragar, assim o motivo da falha fica claro.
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
        # Um registro só com o MAC (16 bytes) não carrega nenhum texto cifrado.
        # O cliente em C o descartaria (ciphertext_len <= MACBYTES), então a API
        # também o recusa.
        pytest.param(b64_fixed(SECRETBOX_MAC_BYTES), id="mac-only"),
    ],
)
def test_rejects_empty_or_invalid_ciphertext(
    client: TestClient, valid_payload: dict, bad_ciphertext: str
):
    payload = {**valid_payload, "ciphertext": bad_ciphertext}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_ciphertext_larger_than_limit(client: TestClient, valid_payload: dict):
    # Um byte acima do máximo. Em base64 isso ainda cabe no limite de caracteres
    # (8216), então quem barra é o validator, que confere o tamanho em BYTES.
    payload = {**valid_payload, "ciphertext": b64_random(MAX_CIPHERTEXT_BYTES + 1)}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_oversized_string_before_decoding(client: TestClient, valid_payload: dict):
    # Os "+ 4" mantêm o comprimento múltiplo de 4, ou seja, é base64 VÁLIDO.
    # Assim o único motivo da rejeição é o max_length da string, que age ANTES
    # de qualquer decodificação (o servidor não gasta CPU com payload abusivo).
    payload = {**valid_payload, "ciphertext": "A" * (MAX_CIPHERTEXT_B64_CHARS + 4)}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 422


def test_rejects_missing_fields(client: TestClient):
    response = client.post("/vault/items", json={})

    assert response.status_code == 422


# --- Alinhamento com o cliente em C ---


def test_accepts_largest_record_the_cli_can_produce(client: TestClient, valid_payload: dict):
    # Prova de compatibilidade: o maior registro que o password manager em C
    # consegue gerar (buffer de 3 * 2048 bytes + 16 do MAC) precisa ser aceito.
    # Se este teste quebrar, a API passou a rejeitar dados legítimos do cliente.
    payload = {**valid_payload, "ciphertext": b64_random(MAX_CIPHERTEXT_BYTES)}

    response = client.post("/vault/items", json=payload)

    assert response.status_code == 201


# --- Segurança: mass assignment e identificadores ---


def test_client_cannot_set_version(client: TestClient, valid_payload: dict):
    # Mass assignment: o cliente tenta impor um campo que pertence ao servidor.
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
