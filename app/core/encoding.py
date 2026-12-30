import base64


def decode_b64(value: str) -> bytes:
    try:
        return base64.b64decode(value)
    except ValueError as exc:
        raise ValueError("Invalid base64") from exc
