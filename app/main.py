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
    get_current_user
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


@app.get("/")
def root():
    return {"message": "Server works"}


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