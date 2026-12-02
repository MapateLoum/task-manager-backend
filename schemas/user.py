from pydantic import BaseModel, EmailStr, Field, field_validator
import re


def validate_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("Le mot de passe doit avoir au moins 8 caractères")
    if len(password) > 100:
        raise ValueError("Le mot de passe est trop long")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Le mot de passe doit contenir au moins une majuscule")
    if not re.search(r"[0-9]", password):
        raise ValueError("Le mot de passe doit contenir au moins un chiffre")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        raise ValueError(
            "Le mot de passe doit contenir au moins un caractère spécial"
        )
    return password


class UserRegister(BaseModel):
    nom: str
    email: EmailStr
    password: str

    @field_validator("nom")
    def nom_valide(cls, v):
        if len(v.strip()) < 2:
            raise ValueError("Le nom doit avoir au moins 2 caractères")
        if len(v) > 50:
            raise ValueError("Le nom ne peut pas dépasser 50 caractères")
        return v.strip()

    @field_validator("password")
    def password_valide(cls, v):
        return validate_password(v)

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class ForgotPassword(BaseModel):
    email: EmailStr

class ResetPassword(BaseModel):
    token: str = Field(min_length=32, max_length=256)
    new_password: str

    @field_validator("new_password")
    def password_valide(cls, v):
        return validate_password(v)

class VerifyResetPasswordCode(BaseModel):
    email: EmailStr
    code: str = Field(pattern=r"^\d{6}$")


class ResetPasswordAfterCode(BaseModel):
    verification_token: str = Field(min_length=32, max_length=256)
    new_password: str

    @field_validator("new_password")
    def password_valide(cls, v):
        return validate_password(v)

class UserResponse(BaseModel):
    id: str
    nom: str
    email: str