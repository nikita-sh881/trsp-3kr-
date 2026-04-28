from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.openapi.docs import get_swagger_ui_html, get_redoc_html
from fastapi.openapi.utils import get_openapi
from pydantic import BaseModel, Field, field_validator
from passlib.context import CryptContext
from typing import Dict, Optional
import secrets
import os

MODE = os.getenv("MODE", "DEV")  
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "docs123")

if MODE == "DEV":
    print(f"Документация защищена: {DOCS_USER} / {DOCS_PASSWORD}")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

security = HTTPBasic()

if MODE == "PROD":
    app = FastAPI(
        title="Secure Authentication API",
        version="2.0.0",
        docs_url=None,     
        redoc_url=None,     
        openapi_url=None   
    )
else:
    app = FastAPI(
        title="Secure Authentication API",
        version="2.0.0",
        docs_url=None,     
        redoc_url=None,    
        openapi_url=None   
    )

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


class UserBase(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, description="Имя пользователя")
    @field_validator('username')
    @classmethod
    def validate_username(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError('Имя пользователя не может быть пустым')
        if not v.isalnum() and not all(c.isalnum() or c == '_' for c in v):
            raise ValueError('Имя пользователя может содержать только буквы, цифры и символ подчеркивания')
        return v.strip().lower()


class User(UserBase):
    password: str = Field(..., min_length=6, max_length=100, description="Пароль")
    @field_validator('password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if len(v) < 6:
            raise ValueError('Пароль должен содержать минимум 6 символов')
        return v

class UserInDB(UserBase):
    hashed_password: str = Field(..., description="Хешированный пароль")

class RegisterResponse(BaseModel):
    message: str
    username: str

class LoginResponse(BaseModel):
    message: str

fake_users_db: Dict[str, UserInDB] = {}


def auth_user(credentials: HTTPBasicCredentials = Depends(security)):
    username = credentials.username
    user_in_db = fake_users_db.get(username)
    
    if user_in_db is None:
        verify_password(credentials.password, "fake_hash_that_does_not_exist")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверное имя пользователя или пароль",
            headers={"WWW-Authenticate": "Basic"},
        )
    
    if not verify_password(credentials.password, user_in_db.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверное имя пользователя или пароль",
            headers={"WWW-Authenticate": "Basic"},
        )
    
    return user_in_db

def auth_docs(credentials: HTTPBasicCredentials = Depends(security)):
    is_username_correct = secrets.compare_digest(credentials.username, DOCS_USER)
    is_password_correct = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    
    if not (is_username_correct and is_password_correct):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверные учетные данные для доступа к документации",
            headers={"WWW-Authenticate": "Basic"},
        )
    
    return credentials.username


if MODE == "DEV":
    
    @app.get("/docs", include_in_schema=False)
    async def custom_swagger_ui_html(auth: str = Depends(auth_docs)):
        openapi_json = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )
        app.openapi_schema = openapi_json
        return get_swagger_ui_html(
            openapi_url="/openapi.json",
            title=f"{app.title} - Swagger UI",
            swagger_js_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js",
            swagger_css_url="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css",
        )
    
    @app.get("/openapi.json", include_in_schema=False)
    async def custom_openapi_json(auth: str = Depends(auth_docs)):
        from fastapi.responses import JSONResponse
        
        if not app.openapi_schema:
            app.openapi_schema = get_openapi(
                title=app.title,
                version=app.version,
                description=app.description,
                routes=app.routes,
            )
        
        return JSONResponse(content=app.openapi_schema)

@app.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
async def register(user: User):
    if user.username in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Пользователь с именем '{user.username}' уже существует"
        )
    
    hashed_password = get_password_hash(user.password)
    user_in_db = UserInDB(username=user.username, hashed_password=hashed_password)
    fake_users_db[user.username] = user_in_db
    
    return RegisterResponse(
        message="Пользователь успешно зарегистрирован",
        username=user.username
    )


@app.get("/login", response_model=LoginResponse)
async def login(user: UserInDB = Depends(auth_user)):
    return LoginResponse(message=f"Welcome, {user.username}!")


@app.get("/users")
async def get_all_users():
    return {
        "users": [
            {
                "username": user.username,
                "hashed_password": user.hashed_password[:20] + "..."
            }
            for user in fake_users_db.values()
        ],
        "total": len(fake_users_db)
    }


@app.get("/")
async def root():
    docs_info = {}
    
    if MODE == "DEV":
        docs_info = {
            "documentation": "Доступна по адресу /docs (требуется аутентификация)",
            "docs_credentials": f"{DOCS_USER} / {DOCS_PASSWORD}"
        }
    else:
        docs_info = {
            "documentation": "Отключена в PROD режиме"
        }
    
    return {
        "app_name": "Secure Authentication API",
        "mode": MODE,
        "version": "2.0.0",
        "endpoints": {
            "/register": "POST - Регистрация",
            "/login": "GET - Аутентификация (Basic Auth)",
            "/users": "GET - Список пользователей"
        },
        **docs_info
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "mode": MODE,
        "docs_enabled": MODE == "DEV"
    }

@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    from fastapi.responses import JSONResponse
    
    if exc.status_code == status.HTTP_401_UNAUTHORIZED:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers={"WWW-Authenticate": "Basic"}
        )
    
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail}
    )