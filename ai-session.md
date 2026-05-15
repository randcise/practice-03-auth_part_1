You are a Senior Cybersecurity Engineer and Backend Security Auditor.

Perform a complete security review of my FastAPI JWT Authentication System project.

The project includes:

- FastAPI backend
- JWT authentication
- Access token expiration (15 minutes)
- Refresh token expiration (7 days)
- Password hashing with bcrypt
- Login rate limiting
- Protected routes using Bearer token authentication
- Role-based authorization (admin, author, reader)
- User registration and login
- Refresh token storage in database
- Password validation using regex
- SQLite database
- Protected profile update and password change endpoints

Please analyze the project for possible:

1. JWT vulnerabilities
2. Authentication weaknesses
3. Authorization flaws
4. Refresh token security issues
5. Password security problems
6. Brute-force attack risks
7. Middleware vulnerabilities
8. API security weaknesses
9. Insecure coding practices
10. Input validation issues
11. Session management problems

For every vulnerability or weakness found:

- explain the issue
- explain the security risk
- explain how it could be exploited
- provide recommendations for fixing or improving it

At the end, provide:

- an overall security assessment
- strengths of the current implementation
- recommended future improvements

Use professional cybersecurity terminology and structure the response clearly.

# FastAPI JWT Authentication System (Practical Work 3)

## requirements.txt

```txt
fastapi
uvicorn
sqlalchemy
python-jose
passlib[bcrypt]
python-multipart
pydantic
email-validator
slowapi
python-dotenv
```

---

# .env

```env
SECRET_KEY=super_secret_key_change_me
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=15
REFRESH_TOKEN_EXPIRE_DAYS=7
DATABASE_URL=sqlite:///./auth.db
```

---

# app/database.py

```python
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from dotenv import load_dotenv
import os

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()
```

---

# app/models.py

```python
from sqlalchemy import Column, Integer, String
from app.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, nullable=False)
    password = Column(String, nullable=False)
    role = Column(String, default="reader")
    refresh_token = Column(String, nullable=True)
    bio = Column(String, nullable=True)
```

---

# app/schemas.py

```python
from pydantic import BaseModel, EmailStr, field_validator
from typing import Optional
import re


class RegisterSchema(BaseModel):
    email: EmailStr
    password: str
    role: str = "reader"

    @field_validator("password")
    def validate_password(cls, value):

        pattern = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$"

        if not re.match(pattern, value):
            raise ValueError(
                "Password must contain uppercase, lowercase and digit"
            )

        return value


class LoginSchema(BaseModel):
    email: EmailStr
    password: str


class RefreshSchema(BaseModel):
    refresh_token: str


class UpdateProfileSchema(BaseModel):
    bio: Optional[str] = None


class ChangePasswordSchema(BaseModel):
    old_password: str
    new_password: str


class UserResponse(BaseModel):
    id: int
    email: str
    role: str
    bio: Optional[str]

    class Config:
        from_attributes = True
```

---

# app/security.py

```python
from datetime import datetime, timedelta
from jose import jwt, JWTError
from passlib.context import CryptContext
from fastapi import HTTPException, status
from dotenv import load_dotenv
import os

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM")
ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES")
)
REFRESH_TOKEN_EXPIRE_DAYS = int(
    os.getenv("REFRESH_TOKEN_EXPIRE_DAYS")
)

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto"
)


def hash_password(password: str):
    return pwd_context.hash(password)



def verify_password(password: str, hashed: str):
    return pwd_context.verify(password, hashed)



def create_access_token(data: dict):
    to_encode = data.copy()

    expire = datetime.utcnow() + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    to_encode.update({"exp": expire})

    return jwt.encode(
        to_encode,
        SECRET_KEY,
        algorithm=ALGORITHM
    )



def create_refresh_token(data: dict):
    to_encode = data.copy()

    expire = datetime.utcnow() + timedelta(
        days=REFRESH_TOKEN_EXPIRE_DAYS
    )

    to_encode.update({"exp": expire})

    return jwt.encode(
        to_encode,
        SECRET_KEY,
        algorithm=ALGORITHM
    )



def verify_token(token: str):
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        return payload

    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )
```

---

# app/dependencies.py

```python
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.security import verify_token

security = HTTPBearer()



def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):

    token = credentials.credentials

    payload = verify_token(token)

    user_id = payload.get("user_id")

    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    return user



def require_role(role: str):

    def role_checker(user=Depends(get_current_user)):

        if user.role != role:
            raise HTTPException(
                status_code=403,
                detail="Access denied"
            )

        return user

    return role_checker
```

---

# app/main.py

```python
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session

from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from fastapi.responses import JSONResponse
from starlette.requests import Request

from app.database import Base, engine, get_db
from app.models import User
from app.schemas import (
    RegisterSchema,
    LoginSchema,
    RefreshSchema,
    UpdateProfileSchema,
    ChangePasswordSchema,
    UserResponse
)

from app.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    verify_token
)

from app.dependencies import (
    get_current_user,
    require_role
)

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="JWT Authentication System"
)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    lambda request, exc: JSONResponse(
        status_code=429,
        content={"detail": "Too many login attempts"}
    )
)

app.add_middleware(SlowAPIMiddleware)


@app.post("/auth/register")
def register(
    data: RegisterSchema,
    db: Session = Depends(get_db)
):

    existing_user = db.query(User).filter(
        User.email == data.email
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=400,
            detail="Email already exists"
        )

    hashed_password = hash_password(data.password)

    user = User(
        email=data.email,
        password=hashed_password,
        role=data.role
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return {
        "message": "User created successfully"
    }


@app.post("/auth/login")
@limiter.limit("5/15minutes")
def login(
    request: Request,
    data: LoginSchema,
    db: Session = Depends(get_db)
):

    user = db.query(User).filter(
        User.email == data.email
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )

    valid_password = verify_password(
        data.password,
        user.password
    )

    if not valid_password:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )

    access_token = create_access_token(
        {
            "user_id": user.id,
            "role": user.role
        }
    )

    refresh_token = create_refresh_token(
        {
            "user_id": user.id
        }
    )

    user.refresh_token = refresh_token

    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }


@app.post("/auth/refresh")
def refresh_token(
    data: RefreshSchema,
    db: Session = Depends(get_db)
):

    payload = verify_token(data.refresh_token)

    user_id = payload.get("user_id")

    user = db.query(User).filter(
        User.id == user_id
    ).first()

    if not user:
        raise HTTPException(status_code=401)

    if user.refresh_token != data.refresh_token:
        raise HTTPException(
            status_code=401,
            detail="Invalid refresh token"
        )

    new_access_token = create_access_token(
        {
            "user_id": user.id,
            "role": user.role
        }
    )

    return {
        "access_token": new_access_token
    }


@app.post("/auth/logout")
def logout(
    user=Depends(get_current_user),
    db: Session = Depends(get_db)
):

    user.refresh_token = None

    db.commit()

    return {
        "message": "Logged out successfully"
    }


@app.get("/auth/me", response_model=UserResponse)
def get_me(
    user=Depends(get_current_user)
):

    return user


@app.patch("/users/profile")
def update_profile(
    data: UpdateProfileSchema,
    user=Depends(get_current_user),
    db: Session = Depends(get_db)
):

    user.bio = data.bio

    db.commit()

    return {
        "message": "Profile updated"
    }


@app.patch("/users/change-password")
def change_password(
    data: ChangePasswordSchema,
    user=Depends(get_current_user),
    db: Session = Depends(get_db)
):

    valid_old_password = verify_password(
        data.old_password,
        user.password
    )

    if not valid_old_password:
        raise HTTPException(
            status_code=400,
            detail="Wrong old password"
        )

    user.password = hash_password(
        data.new_password
    )

    db.commit()

    return {
        "message": "Password updated"
    }


@app.get("/admin")
def admin_only(
    user=Depends(require_role("admin"))
):

    return {
        "message": "Welcome admin"
    }
```

---

# README.md

````md
# JWT Authentication System

## Features

- JWT authentication
- Access token (15 min)
- Refresh token (7 days)
- Password hashing with bcrypt
- Rate limiting
- Role-based authorization
- Protected routes
- Profile update
- Password changing

---

## Installation

```bash
pip install -r requirements.txt
````

---

## Run project

```bash
uvicorn app.main:app --reload
```

---

## Swagger Documentation

```txt
http://127.0.0.1:8000/docs
```

---

## Register

```bash
curl -X POST http://127.0.0.1:8000/auth/register \
-H "Content-Type: application/json" \
-d '{
"email":"test@test.com",
"password":"Password123",
"role":"reader"
}'
```

---

## Login

```bash
curl -X POST http://127.0.0.1:8000/auth/login \
-H "Content-Type: application/json" \
-d '{
"email":"test@test.com",
"password":"Password123"
}'
```
Swagger:

```txt
http://127.0.0.1:8000/docs
```
