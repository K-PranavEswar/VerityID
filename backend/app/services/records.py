from fastapi import HTTPException
from ..models import User


def fields(row, names):
    return {key: getattr(row, key) for key in names.split()}


def profile(row):
    return fields(
        row,
        "id full_name email phone role verification_status account_status behavioral_consent created_at identity_access_status identity_access_reason identity_review_required",
    )


def member(db, ident):
    user = db.get(User, ident)
    if not user or user.role != "User":
        raise HTTPException(404, "User was not found")
    return user
