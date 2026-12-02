
"""Helpers de cifrado simetrico para secretos almacenados en base de datos"""
from __future__ import annotations
from cryptography.fernet import Fernet, InvalidToken

def encrypt_secret(plaintext: str, encryption_key: str) -> str:
    """Cifra un texto plano usando una clave Fernet en Base64"""
    fernet = Fernet(encryption_key.encode("utf-8"))
    return fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str, encryption_key: str) -> str:
    """esta funcion descifra un token Fernet o lanza el error pues en caso sea invalido el token"""
    fernet = Fernet(encryption_key.encode("utf-8"))
    try:
        return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("No se pudo descifrar el token") from exc
        

