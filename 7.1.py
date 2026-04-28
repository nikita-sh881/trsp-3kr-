from fastapi import FastAPI, HTTPException, status, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
from enum import Enum
import jwt
import secrets
import os
from passlib.context import CryptContext

app = FastAPI()

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "secret-key")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

security = HTTPBearer()

class UserRole(str, Enum):
    ADMIN = "admin"
    USER = "user"
    GUEST = "guest"


class Permission(str, Enum):
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"
    MANAGE_USERS = "manage_users"
    VIEW_LOGS = "view_logs"
    MANAGE_ROLES = "manage_roles"

ROLE_PERMISSIONS: Dict[UserRole, List[Permission]] = {
    UserRole.ADMIN: [
        Permission.CREATE, Permission.READ, Permission.UPDATE, Permission.DELETE,
        Permission.MANAGE_USERS, Permission.VIEW_LOGS, Permission.MANAGE_ROLES
    ],
    UserRole.USER: [
        Permission.READ, Permission.UPDATE
    ],
    UserRole.GUEST: [
        Permission.READ
    ]
}

RESOURCE_ACCESS = {
    "products": {
        "create": [UserRole.ADMIN],
        "read": [UserRole.ADMIN, UserRole.USER, UserRole.GUEST],
        "update": [UserRole.ADMIN, UserRole.USER],
        "delete": [UserRole.ADMIN]
    },
    "users": {
        "create": [UserRole.ADMIN],
        "read": [UserRole.ADMIN],
        "update": [UserRole.ADMIN],
        "delete": [UserRole.ADMIN]
    },
    "profile": {
        "read": [UserRole.ADMIN, UserRole.USER, UserRole.GUEST],
        "update": [UserRole.ADMIN, UserRole.USER]
    },
    "admin_logs": {
        "read": [UserRole.ADMIN]
    }
}

class UserRegister(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6)
    role: UserRole = Field(default=UserRole.USER)

class UserLogin(BaseModel):
    username: str
    password: str

class UserInDB(BaseModel):
    username: str
    hashed_password: str
    role: UserRole
    created_at: datetime
    last_login: Optional[datetime] = None


class Product(BaseModel):
    id: int
    name: str
    price: float
    category: str
    created_by: str
    created_at: datetime


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: Dict[str, Any]

fake_users_db: Dict[str, UserInDB] = {}

fake_products_db: Dict[int, Product] = {}
next_product_id = 1

def init_test_data():
    if "admin" not in fake_users_db:
        fake_users_db["admin"] = UserInDB(
            username="admin",
            hashed_password=pwd_context.hash("admin123"),
            role=UserRole.ADMIN,
            created_at=datetime.utcnow()
        )
    
    if "user1" not in fake_users_db:
        fake_users_db["user1"] = UserInDB(
            username="user1",
            hashed_password=pwd_context.hash("user123"),
            role=UserRole.USER,
            created_at=datetime.utcnow()
        )
    
    if "guest1" not in fake_users_db:
        fake_users_db["guest1"] = UserInDB(
            username="guest1",
            hashed_password=pwd_context.hash("guest123"),
            role=UserRole.GUEST,
            created_at=datetime.utcnow()
        )

    global next_product_id
    fake_products_db[next_product_id] = Product(
        id=next_product_id,
        name="Laptop",
        price=999.99,
        category="Electronics",
        created_by="admin",
        created_at=datetime.utcnow()
    )
    next_product_id += 1
    
    fake_products_db[next_product_id] = Product(
        id=next_product_id,
        name="Mouse",
        price=29.99,
        category="Accessories",
        created_by="admin",
        created_at=datetime.utcnow()
    )
    next_product_id += 1

def create_access_token(username: str, role: UserRole) -> str:
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": username,
        "role": role.value,
        "exp": expire,
        "iat": datetime.utcnow()
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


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


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    token = credentials.credentials
    payload = verify_token(token)
    
    username = payload.get("sub")
    role = payload.get("role")
    
    if not username or not role:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    
    if username not in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    
    return {"username": username, "role": UserRole(role)}


def check_permission(required_roles: List[UserRole]):
    def role_checker(current_user: dict = Depends(get_current_user)):
        if current_user["role"] not in required_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return current_user
    return role_checker


def check_resource_permission(resource: str, action: str):
    def permission_checker(current_user: dict = Depends(get_current_user)):
        allowed_roles = RESOURCE_ACCESS.get(resource, {}).get(action, [])
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return current_user
    return permission_checker

@app.post("/register", status_code=status.HTTP_201_CREATED)
async def register(user_data: UserRegister):
    if user_data.username in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists"
        )
    
    hashed_password = pwd_context.hash(user_data.password)
    
    fake_users_db[user_data.username] = UserInDB(
        username=user_data.username,
        hashed_password=hashed_password,
        role=user_data.role,
        created_at=datetime.utcnow()
    )
    
    return {
        "message": "User created successfully",
        "username": user_data.username,
        "role": user_data.role.value
    }


@app.post("/login", response_model=LoginResponse)
async def login(login_data: UserLogin):
    user = fake_users_db.get(login_data.username)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )
    
    if not pwd_context.verify(login_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )

    user.last_login = datetime.utcnow()

    token = create_access_token(user.username, user.role)
    
    return LoginResponse(
        access_token=token,
        user={
            "username": user.username,
            "role": user.role.value,
            "member_since": user.created_at.isoformat()
        }
    )

@app.get("/products")
async def get_products(current_user: dict = Depends(check_resource_permission("products", "read"))):
    return {
        "products": [product.dict() for product in fake_products_db.values()],
        "total": len(fake_products_db)
    }


@app.get("/products/{product_id}")
async def get_product(product_id: int, current_user: dict = Depends(check_resource_permission("products", "read"))):
    product = fake_products_db.get(product_id)
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    return product


@app.post("/products")
async def create_product(
    product_data: dict,
    current_user: dict = Depends(check_resource_permission("products", "create"))
):
    global next_product_id
    
    new_product = Product(
        id=next_product_id,
        name=product_data.get("name"),
        price=product_data.get("price"),
        category=product_data.get("category"),
        created_by=current_user["username"],
        created_at=datetime.utcnow()
    )
    
    fake_products_db[next_product_id] = new_product
    next_product_id += 1
    
    return {"message": "Product created", "product": new_product.dict()}


@app.put("/products/{product_id}")
async def update_product(
    product_id: int,
    product_data: dict,
    current_user: dict = Depends(check_resource_permission("products", "update"))
):
    product = fake_products_db.get(product_id)
    if not product:
        raise HTTPException(status_code=404)
    
    if "name" in product_data:
        product.name = product_data["name"]
    if "price" in product_data:
        product.price = product_data["price"]
    if "category" in product_data:
        product.category = product_data["category"]
    
    return {"message": "Product updated", "product": product.dict()}


@app.delete("/products/{product_id}")
async def delete_product(
    product_id: int,
    current_user: dict = Depends(check_resource_permission("products", "delete"))
):
    if product_id not in fake_products_db:
        raise HTTPException(status_code=404)
    
    deleted_product = fake_products_db.pop(product_id)
    return {"message": "Product deleted", "product": deleted_product.dict()}

@app.get("/admin/users")
async def get_all_users(current_user: dict = Depends(check_resource_permission("users", "read"))):
    users = []
    for user in fake_users_db.values():
        users.append({
            "username": user.username,
            "role": user.role.value,
            "created_at": user.created_at.isoformat(),
            "last_login": user.last_login.isoformat() if user.last_login else None
        })
    
    return {"users": users, "total": len(users)}


@app.delete("/admin/users/{username}")
async def delete_user(
    username: str,
    current_user: dict = Depends(check_resource_permission("users", "delete"))
):
    if username not in fake_users_db:
        raise HTTPException(status_code=404)
    
    if username == current_user["username"]:
        raise HTTPException(status_code=400)
    
    deleted_user = fake_users_db.pop(username)
    return {"message": f"User {username} deleted", "role": deleted_user.role.value}

@app.get("/profile")
async def get_profile(current_user: dict = Depends(check_resource_permission("profile", "read"))):
    user = fake_users_db[current_user["username"]]
    return {
        "username": user.username,
        "role": user.role.value,
        "member_since": user.created_at.isoformat(),
        "last_login": user.last_login.isoformat() if user.last_login else None
    }


@app.put("/profile")
async def update_profile(
    profile_data: dict,
    current_user: dict = Depends(check_resource_permission("profile", "update"))
):
    return {
        "message": "Profile updated",
        "username": current_user["username"],
        "updates": profile_data
    }

@app.get("/admin/logs")
async def get_system_logs(current_user: dict = Depends(check_resource_permission("admin_logs", "read"))):
    return {
        "logs": [
            {"timestamp": datetime.utcnow().isoformat(), "event": "System started"},
            {"timestamp": datetime.utcnow().isoformat(), "event": "User logged in"},
        ],
    }


@app.get("/admin/role-info")
async def get_role_info(current_user: dict = Depends(check_permission([UserRole.ADMIN]))):
    return {
        "roles": {
            role.value: {
                "permissions": [p.value for p in permissions]
            }
            for role, permissions in ROLE_PERMISSIONS.items()
        },
        "resource_access": RESOURCE_ACCESS
    }

@app.get("/")
async def root():
    return {
        "app_name": "RBAC Authentication API",
        "version": "1.0.0",
        "roles": [role.value for role in UserRole],
        "endpoints": {
            "public": {
                "POST /register": "Register new user",
                "POST /login": "Login to get JWT token",
                "GET /": "This info"
            },
            "authenticated": {
                "GET /profile": "Get user profile",
                "PUT /profile": "Update user profile"
            },
            "products": {
                "GET /products": "List all products (all roles)",
                "GET /products/{id}": "Get product by ID (all roles)",
                "POST /products": "Create product (admin only)",
                "PUT /products/{id}": "Update product (admin, user)",
                "DELETE /products/{id}": "Delete product (admin only)"
            },
            "admin_only": {
                "GET /admin/users": "List all users",
                "DELETE /admin/users/{username}": "Delete user",
                "GET /admin/logs": "View system logs",
                "GET /admin/role-info": "View role information"
            }
        },
        "test_credentials": {
            "admin": "admin123",
            "user1": "user123",
            "guest1": "guest123"
        }
    }

init_test_data()