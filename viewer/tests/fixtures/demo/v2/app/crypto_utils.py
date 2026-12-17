import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)
