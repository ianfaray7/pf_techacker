"""
Testes para autenticação
"""

import pytest
from src.utils.auth import (
    verify_password, get_password_hash, authenticate_user,
    create_access_token, decode_token, get_user
)


def test_password_hashing():
    """Testa hash de senha"""
    password = "test_password_123"
    hashed = get_password_hash(password)
    
    assert hashed != password
    assert verify_password(password, hashed)
    assert not verify_password("wrong_password", hashed)


def test_user_authentication():
    """Testa autenticação de usuário"""
    # Usuário válido
    user = authenticate_user("admin", "secret")
    assert user is not None
    assert user.username == "admin"
    
    # Usuário inválido
    user = authenticate_user("admin", "wrong_password")
    assert user is None
    
    # Usuário inexistente
    user = authenticate_user("nonexistent", "password")
    assert user is None


def test_token_creation_and_decoding():
    """Testa criação e decodificação de token"""
    data = {
        "sub": "testuser",
        "user_id": 1,
        "company": "Test Company"
    }
    
    token = create_access_token(data)
    assert token is not None
    assert isinstance(token, str)
    
    # Decodifica token
    decoded = decode_token(token)
    assert decoded is not None
    assert decoded.username == "testuser"
    assert decoded.user_id == 1
    assert decoded.company == "Test Company"


def test_invalid_token():
    """Testa token inválido"""
    invalid_token = "invalid.token.here"
    decoded = decode_token(invalid_token)
    assert decoded is None


def test_get_user():
    """Testa busca de usuário"""
    # Usuário existente
    user = get_user("admin")
    assert user is not None
    assert user.username == "admin"
    assert user.company == "TecHacker"
    
    # Usuário inexistente
    user = get_user("nonexistent")
    assert user is None
