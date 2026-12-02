

from __future__ import annotations

# test para las crypto 

import pytest 
from cryptography.fernet import Fernet
from app.core.crypto import decrypt_secret, encrypt_secret


# Funcionas para testear el funcionamiento de los encriptadores y desencriptadores
# lo hago en ingles porque es la manera practica, y para practicar el ingles de paso.

def test_encrypt_and_decrypt_roundtrip():
    key = Fernet.generate_key().decode()
    original = "AIzaSySecretDemo123Kevin"
    encrypted = encrypt_secret(original, key)
    
    # assert <condicion> = garantizo que esto es verdadero, si es falso, aborta el programa con 
    # AssertionError , basicamente es equivalente al if not: raise  
    # este test genera un secret, verifica que sea diferente, y luego de desencripta para comparar
    # con el original 
    assert encrypted != original
    assert decrypt_secret(encrypted, key ) == original

def test_decrypt_fails_with_wrong_key_or_corrupted_token():
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    encrypted = encrypt_secret("sk-demo-key", key_a)

    with pytest.raises(ValueError):
        decrypt_secret(encrypted, key_b)

    corrupted = encrypted[:-4] + ("A" if encrypted[-4] != "A" else "B") + encrypted[-3:]
    with pytest.raises(ValueError):
        decrypt_secret(corrupted , key_a)

