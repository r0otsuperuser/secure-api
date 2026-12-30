from argon2 import PasswordHasher

_hasher = PasswordHasher()


def hash_auth_key(auth_key: bytes) -> str:
    return _hasher.hash(auth_key)
