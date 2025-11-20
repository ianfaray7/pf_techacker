"""
Utilitários de autenticação e segurança
JWT tokens, hash de senhas, etc.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional, Dict
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel


# Timezone de Brasília (UTC-3)
BRAZIL_TZ = timezone(timedelta(hours=-3))


def get_brasilia_time():
    """Retorna o horário atual de Brasília"""
    return datetime.now(BRAZIL_TZ)


# Configurações de segurança
SECRET_KEY = "your-secret-key-change-this-in-production-use-env-variable"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 480  # 8 horas


pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class TokenData(BaseModel):
    """Dados do token JWT"""
    username: Optional[str] = None
    user_id: Optional[int] = None
    company: Optional[str] = None


class User(BaseModel):
    """Modelo de usuário"""
    id: int
    username: str
    email: str
    company: str
    is_active: bool = True


class UserInDB(User):
    """Usuário com hash de senha"""
    hashed_password: str


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifica se a senha está correta"""
    try:
        # Tentar bcrypt primeiro
        return pwd_context.verify(plain_password, hashed_password)
    except:
        # Fallback para SHA256 (desenvolvimento)
        import hashlib
        return hashlib.sha256(plain_password.encode()).hexdigest() == hashed_password


def get_password_hash(password: str) -> str:
    """Gera hash da senha"""
    try:
        return pwd_context.hash(password)
    except Exception as e:
        # Fallback simples para desenvolvimento (NÃO usar em produção!)
        import hashlib
        return hashlib.sha256(password.encode()).hexdigest()


# Banco de dados simulado de usuários
fake_users_db = {
    "admin": {
        "id": 1,
        "username": "admin",
        "email": "admin@techacker.com",
        "company": "TecHacker",
        "hashed_password": "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b",  # secret (SHA256 fallback)
        "is_active": True
    },
    "user1": {
        "id": 2,
        "username": "user1",
        "email": "user1@company1.com",
        "company": "Company 1",
        "hashed_password": "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b",  # secret (SHA256 fallback)
        "is_active": True
    },
    "user2": {
        "id": 3,
        "username": "user2",
        "email": "user2@company2.com",
        "company": "Company 2",
        "hashed_password": "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b",  # secret (SHA256 fallback)
        "is_active": True
    }
}


def get_user(username: str) -> Optional[UserInDB]:
    """Busca usuário no banco de dados"""
    if username in fake_users_db:
        user_dict = fake_users_db[username]
        return UserInDB(**user_dict)
    return None


def authenticate_user(username: str, password: str) -> Optional[UserInDB]:
    """Autentica usuário"""
    user = get_user(username)
    if not user:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Cria token JWT"""
    to_encode = data.copy()
    
    if expires_delta:
        expire = get_brasilia_time() + expires_delta
    else:
        expire = get_brasilia_time() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire.timestamp()})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    
    return encoded_jwt


def decode_token(token: str) -> Optional[TokenData]:
    """Decodifica token JWT"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        user_id: int = payload.get("user_id")
        company: str = payload.get("company")
        
        if username is None:
            return None
        
        return TokenData(username=username, user_id=user_id, company=company)
    
    except JWTError:
        return None


def create_new_user(username: str, email: str, company: str, password: str) -> User:
    """Cria novo usuário (para demonstração)"""
    user_id = len(fake_users_db) + 1
    hashed_password = get_password_hash(password)
    
    fake_users_db[username] = {
        "id": user_id,
        "username": username,
        "email": email,
        "company": company,
        "hashed_password": hashed_password,
        "is_active": True
    }
    
    return User(
        id=user_id,
        username=username,
        email=email,
        company=company,
        is_active=True
    )
