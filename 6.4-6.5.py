from fastapi import FastAPI, HTTPException, status, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, field_validator
from typing import Dict, Optional
from datetime import datetime, timedelta
import jwt
import secrets
import os
from passlib.context import CryptContext
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

app = FastAPI()

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "secret-key")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()

class UserRegister(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6, max_length=100)
    
    @field_validator('username')
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError('Username cannot be empty')
        if not v.isalnum() and not all(c.isalnum() or c == '_' for c in v):
            raise ValueError('Username can only contain letters, numbers, and underscores')
        return v.strip().lower()
    
    @field_validator('password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 6:
            raise ValueError('Password must be at least 6 characters long')
        return v

class UserLogin(BaseModel):
    username: str
    password: str


class UserInDB(BaseModel):
    username: str
    hashed_password: str
    created_at: datetime
    last_login: Optional[datetime] = None


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class MessageResponse(BaseModel):
    message: str
    detail: Optional[str] = None

fake_users_db: Dict[str, UserInDB] = {}

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(username: str, expires_delta: Optional[timedelta] = None) -> str:
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    payload = {
        "sub": username,
        "exp": expire,
        "iat": datetime.utcnow()
    }
    
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token


def verify_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        )


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    payload = verify_token(token)
    username = payload.get("sub")
    
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        )

    if username not in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    return username


@app.post("/register", status_code=status.HTTP_201_CREATED, response_model=MessageResponse)
@limiter.limit("1/minute") 
async def register(request: Request, user_data: UserRegister):
    user_exists = False
    for existing_user in fake_users_db.keys():
        if secrets.compare_digest(existing_user, user_data.username):
            user_exists = True
            break
    
    if user_exists:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
        )

    hashed_password = hash_password(user_data.password)

    fake_users_db[user_data.username] = UserInDB(
        username=user_data.username,
        hashed_password=hashed_password,
        created_at=datetime.utcnow()
    )
    
    return MessageResponse(message="New user created")

@app.post("/login", response_model=LoginResponse)
@limiter.limit("5/minute")  
async def login(request: Request, login_data: UserLogin):
    found_user = None
    for username in fake_users_db.keys():
        if secrets.compare_digest(username, login_data.username):
            found_user = username
            break
    
    if not found_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
        )
    
    user = fake_users_db[found_user]

    if not verify_password(login_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    
    user.last_login = datetime.utcnow()
    
    access_token = create_access_token(user.username)
    
    return LoginResponse(access_token=access_token)


@app.get("/protected_resource")
async def protected_resource(current_user: str = Depends(get_current_user)):
    user = fake_users_db[current_user]
    
    return {
        "status": "success",
        "user": current_user,
        "member_since": user.created_at.isoformat(),
        "last_login": user.last_login.isoformat() if user.last_login else None,
        "timestamp": datetime.utcnow().isoformat()
    }


@app.get("/protected_resource/user-info")
async def get_user_info(current_user: str = Depends(get_current_user)):
    user = fake_users_db[current_user]
    
    return {
        "username": user.username,
        "member_since": user.created_at.isoformat(),
        "last_login": user.last_login.isoformat() if user.last_login else None,
    }


@app.get("/users")
async def get_all_users():
    return {
        "users": list(fake_users_db.keys()),
        "total": len(fake_users_db)
    }


@app.get("/")
async def root():
    return {
        "app_name": "JWT Authentication API",
        "version": "3.0.0",
        "features": [
            "User registration with password hashing",
            "JWT authentication",
            "Rate limiting (1 req/min for register, 5 req/min for login)",
            "Timing attack protection with secrets.compare_digest",
            "Password hashing with bcrypt"
        ],
        "endpoints": {
            "POST /register": "Register new user (1 req/min)",
            "POST /login": "Login and get JWT token (5 req/min)",
            "GET /protected_resource": "Access protected resource",
            "GET /protected_resource/user-info": "Get user information",
            "GET /users": "List all users",
            "POST /refresh": "Refresh JWT token",
            "POST /verify-token": "Verify JWT token"
        },
        "test_credentials": {
            "После регистрации используйте свои данные": ""
        }
    }


@app.post("/refresh")
async def refresh_token(current_user: str = Depends(get_current_user)):
    new_token = create_access_token(current_user)
    return {
        "access_token": new_token,
        "token_type": "bearer"
    }


@app.post("/verify-token")
async def verify_token_endpoint(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    payload = verify_token(token)
    
    exp_timestamp = payload.get("exp")
    if exp_timestamp:
        exp_time = datetime.fromtimestamp(exp_timestamp)
        is_expired = exp_time < datetime.utcnow()
    else:
        is_expired = False
    
    return {
        "valid": not is_expired,
        "username": payload.get("sub"),
        "expires_at": datetime.fromtimestamp(exp_timestamp).isoformat() if exp_timestamp else None,
        "is_expired": is_expired
    }


@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    from fastapi.responses import JSONResponse
    
    if exc.status_code == status.HTTP_401_UNAUTHORIZED:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail}
    )