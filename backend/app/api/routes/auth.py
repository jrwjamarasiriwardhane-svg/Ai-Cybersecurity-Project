from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.config import JWT_EXPIRY_MINUTES
from app.security import (
    AuthPrincipal,
    authenticate_user,
    create_jwt_token,
    enforce_rate_limit,
    require_auth,
)

router = APIRouter()


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


@router.post("/login")
def login(payload: LoginRequest, request: Request):
    enforce_rate_limit(request, bucket="auth_login", ai_endpoint=True)
    user = authenticate_user(payload.username, payload.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = create_jwt_token(subject=user["username"], role=user["role"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in_minutes": JWT_EXPIRY_MINUTES,
        "user": user,
    }


@router.get("/me")
def whoami(principal: AuthPrincipal = Depends(require_auth)):
    return {
        "username": principal.subject,
        "role": principal.role,
        "auth_type": principal.auth_type,
    }
