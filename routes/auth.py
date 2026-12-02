import asyncio
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import logging
import secrets
import smtplib

from fastapi import APIRouter, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from database import db
from schemas.user import (
    ForgotPassword,
    ResetPassword,
    ResetPasswordAfterCode,
    VerifyResetPasswordCode,
    UserLogin,
    UserRegister,
)
from auth.hash import hash_password, verify_password
from auth.email import get_email_settings, send_password_reset_email
from auth.jwt import SECRET_KEY, create_access_token, verify_token
from auth.reset_code import (
    generate_reset_code,
    hash_reset_code,
    verify_reset_code,
)
from bson import ObjectId
from slowapi import Limiter
from slowapi.util import get_remote_address
from fastapi import Request
from pydantic import BaseModel, field_validator
from typing import Optional

logger = logging.getLogger(__name__)
limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/auth", tags=["Auth"])
security = HTTPBearer()

# ── Schemas locaux ─────────────────────────────────────────────────────────────

class UpdateProfile(BaseModel):
    nom: str

    @field_validator("nom")
    def nom_valide(cls, v):
        if len(v.strip()) < 2:
            raise ValueError("Le nom doit avoir au moins 2 caractères")
        if len(v) > 50:
            raise ValueError("Le nom ne peut pas dépasser 50 caractères")
        return v.strip()

class UpdatePassword(BaseModel):
    current_password: str
    new_password: str

    @field_validator("new_password")
    def password_valide(cls, v):
        if len(v) < 8:
            raise ValueError("Minimum 8 caractères")
        if not any(c.isupper() for c in v):
            raise ValueError("Au moins une majuscule")
        if not any(c.isdigit() for c in v):
            raise ValueError("Au moins un chiffre")
        if not any(c in "!@#$%^&*(),.?\":{}|<>" for c in v):
            raise ValueError("Au moins un caractère spécial")
        return v

# ── Helper ─────────────────────────────────────────────────────────────────────

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    payload = verify_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Token invalide ou expiré")
    return payload

# ── Routes ─────────────────────────────────────────────────────────────────────

@router.post("/register")
async def register(user: UserRegister):
    existing = await db.users.find_one({"email": user.email})
    if existing:
        raise HTTPException(status_code=400, detail="Email déjà utilisé")
    new_user = {
        "nom": user.nom,
        "email": user.email,
        "password": hash_password(user.password)
    }
    result = await db.users.insert_one(new_user)
    return {"message": "Compte créé avec succès", "id": str(result.inserted_id)}

@router.post("/login")
@limiter.limit("5/minute")
async def login(request: Request, user: UserLogin):
    db_user = await db.users.find_one({"email": user.email})
    if not db_user:
        raise HTTPException(status_code=401, detail="Email ou mot de passe incorrect")
    if not verify_password(user.password, db_user["password"]):
        raise HTTPException(status_code=401, detail="Email ou mot de passe incorrect")
    token = create_access_token({"sub": str(db_user["_id"]), "email": db_user["email"]})
    return {"access_token": token, "token_type": "bearer"}

@router.post("/forgot-password")
@limiter.limit("3/hour")
async def forgot_password(request: Request, data: ForgotPassword):
    try:
        settings = get_email_settings()
    except ValueError as exc:
        logger.error("Password reset email configuration is invalid: %s", exc)
        raise HTTPException(
            status_code=503,
            detail="La réinitialisation par email n'est pas configurée.",
        ) from exc

    if not SECRET_KEY:
        logger.error("Password reset code signing is not configured.")
        raise HTTPException(
            status_code=503,
            detail="La réinitialisation par email n'est pas configurée.",
        )

    email = str(data.email)
    user = await db.users.find_one({"email": email})
    if user:
        code = generate_reset_code()
        code_hash = hash_reset_code(email, code, SECRET_KEY)
        expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
        await db.users.update_one(
            {"_id": user["_id"]},
            {
                "$set": {
                    "reset_code_hash": code_hash,
                    "reset_code_expires_at": expires_at,
                    "reset_code_attempts": 0,
                },
                "$unset": {
                    "reset_session_hash": "",
                    "reset_session_expires_at": "",
                    "reset_token_hash": "",
                    "reset_token_expires_at": "",
                },
            },
        )

        try:
            await asyncio.to_thread(
                send_password_reset_email,
                email,
                code,
                settings,
            )
        except (smtplib.SMTPException, OSError) as exc:
            logger.exception("Password reset email delivery failed")
            await db.users.update_one(
                {"_id": user["_id"], "reset_code_hash": code_hash},
                {
                    "$unset": {
                        "reset_code_hash": "",
                        "reset_code_expires_at": "",
                        "reset_code_attempts": "",
                    }
                },
            )
            raise HTTPException(
                status_code=503,
                detail="Impossible d'envoyer l'email de réinitialisation.",
            ) from exc

    return {
        "message": (
            "Si un compte est associé à cette adresse, "
            "un code de réinitialisation va être envoyé."
        )
    }

@router.post("/verify-reset-code")
@limiter.limit("10/minute")
async def verify_reset_password_code(
    request: Request,
    data: VerifyResetPasswordCode,
):
    if not SECRET_KEY:
        logger.error("Password reset code signing is not configured.")
        raise HTTPException(
            status_code=503,
            detail="La réinitialisation par email n'est pas configurée.",
        )

    email = str(data.email)
    now = datetime.now(timezone.utc)
    user = await db.users.find_one(
        {
            "email": email,
            "reset_code_expires_at": {"$gt": now},
            "reset_code_attempts": {"$lt": 5},
        }
    )
    if not user:
        raise HTTPException(
            status_code=400,
            detail="Code invalide ou expiré. Demande un nouveau code.",
        )

    stored_hash = user.get("reset_code_hash")
    if not stored_hash:
        raise HTTPException(
            status_code=400,
            detail="Code invalide ou expiré. Demande un nouveau code.",
        )

    code_is_valid = verify_reset_code(
        email,
        data.code,
        SECRET_KEY,
        stored_hash,
    )

    if not code_is_valid:
        await db.users.update_one(
            {
                "_id": user["_id"],
                "reset_code_hash": stored_hash,
                "reset_code_expires_at": {"$gt": now},
                "reset_code_attempts": {"$lt": 5},
            },
            {"$inc": {"reset_code_attempts": 1}},
        )
        await db.users.update_one(
            {
                "_id": user["_id"],
                "reset_code_attempts": {"$gte": 5},
            },
            {
                "$unset": {
                    "reset_code_hash": "",
                    "reset_code_expires_at": "",
                    "reset_code_attempts": "",
                }
            },
        )
        raise HTTPException(
            status_code=400,
            detail="Code invalide ou expiré. Demande un nouveau code.",
        )

    verification_token = secrets.token_urlsafe(32)
    verification_hash = sha256(
        verification_token.encode("utf-8")
    ).hexdigest()
    result = await db.users.update_one(
        {
            "_id": user["_id"],
            "reset_code_hash": stored_hash,
            "reset_code_expires_at": {"$gt": now},
            "reset_code_attempts": {"$lt": 5},
        },
        {
            "$set": {
                "reset_session_hash": verification_hash,
                "reset_session_expires_at": now + timedelta(minutes=15),
            },
            "$unset": {
                "reset_code_hash": "",
                "reset_code_expires_at": "",
                "reset_code_attempts": "",
                "reset_token_hash": "",
                "reset_token_expires_at": "",
            },
        },
    )
    if result.matched_count == 0:
        raise HTTPException(
            status_code=400,
            detail="Code invalide ou expiré. Demande un nouveau code.",
        )

    return {
        "verification_token": verification_token,
        "expires_in": 15 * 60,
    }

@router.post("/reset-password-verified")
@limiter.limit("10/minute")
async def reset_password_after_code(
    request: Request,
    data: ResetPasswordAfterCode,
):
    verification_hash = sha256(
        data.verification_token.encode("utf-8")
    ).hexdigest()
    result = await db.users.update_one(
        {
            "reset_session_hash": verification_hash,
            "reset_session_expires_at": {
                "$gt": datetime.now(timezone.utc)
            },
        },
        {
            "$set": {"password": hash_password(data.new_password)},
            "$unset": {
                "reset_session_hash": "",
                "reset_session_expires_at": "",
            },
        },
    )
    if result.matched_count == 0:
        raise HTTPException(
            status_code=400,
            detail="La vérification a expiré. Demande un nouveau code.",
        )

    return {"message": "Mot de passe réinitialisé avec succès."}

@router.post("/reset-password")
@limiter.limit("10/minute")
async def reset_password(request: Request, data: ResetPassword):
    token_hash = sha256(data.token.encode("utf-8")).hexdigest()
    result = await db.users.update_one(
        {
            "reset_token_hash": token_hash,
            "reset_token_expires_at": {"$gt": datetime.now(timezone.utc)},
        },
        {
            "$set": {"password": hash_password(data.new_password)},
            "$unset": {
                "reset_token_hash": "",
                "reset_token_expires_at": "",
                "reset_code_hash": "",
                "reset_code_expires_at": "",
                "reset_code_attempts": "",
                "reset_session_hash": "",
                "reset_session_expires_at": "",
            },
        },
    )
    if result.matched_count == 0:
        raise HTTPException(
            status_code=400,
            detail="Lien invalide ou expiré. Demande un nouveau code.",
        )

    return {"message": "Mot de passe réinitialisé avec succès."}

@router.get("/me")
async def get_me(current_user: dict = Depends(get_current_user)):
    user = await db.users.find_one({"_id": ObjectId(current_user["sub"])})
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")
    return {
        "id": str(user["_id"]),
        "nom": user["nom"],
        "email": user["email"]
    }

@router.put("/me")
async def update_profile(data: UpdateProfile, current_user: dict = Depends(get_current_user)):
    user = await db.users.find_one({"_id": ObjectId(current_user["sub"])})
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")
    await db.users.update_one(
        {"_id": ObjectId(current_user["sub"])},
        {"$set": {"nom": data.nom}}
    )
    return {
        "id": str(user["_id"]),
        "nom": data.nom,
        "email": user["email"]
    }

@router.put("/me/password")
async def update_password(data: UpdatePassword, current_user: dict = Depends(get_current_user)):
    user = await db.users.find_one({"_id": ObjectId(current_user["sub"])})
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur non trouvé")
    if not verify_password(data.current_password, user["password"]):
        raise HTTPException(status_code=400, detail="Mot de passe actuel incorrect")
    await db.users.update_one(
        {"_id": ObjectId(current_user["sub"])},
        {"$set": {"password": hash_password(data.new_password)}}
    )
    return {"message": "Mot de passe mis à jour avec succès"}