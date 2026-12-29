"""Interactive, local-only administrator provisioning; never invoked at startup."""

import re
import warnings
from getpass import GetPassWarning, getpass

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import func, or_, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.database import Session, initialize_schema
from app.models import User
from app.schemas import strong
from app.security import hasher


class AdminCreationError(ValueError):
    pass


def create_admin(username, email, password, confirmation):
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,63}", username):
        raise AdminCreationError(
            "Use a 3-64 character username with letters, numbers, dots, underscores or hyphens."
        )
    try:
        email = str(TypeAdapter(EmailStr).validate_python(email.strip())).lower()
    except ValidationError:
        raise AdminCreationError("Enter a valid email address.") from None
    try:
        strong(password)
    except ValueError:
        raise AdminCreationError(
            "Use 12-128 password characters with uppercase, lowercase and a number."
        ) from None
    if password != confirmation:
        raise AdminCreationError("Passwords differ.")
    if username in password.casefold() or email.split("@")[0] in password.casefold():
        raise AdminCreationError(
            "The password must not contain your username or email name."
        )

    encoded = hasher.hash(password)
    initialize_schema()
    with Session() as db:
        try:
            db.execute(text("BEGIN IMMEDIATE"))
            if (
                db.query(User.id)
                .filter(
                    or_(
                        func.lower(User.username) == username,
                        func.lower(User.email) == email,
                    )
                )
                .first()
            ):
                raise AdminCreationError(
                    "An account with this username or email already exists."
                )
            account = User(
                username=username,
                full_name=username,
                email=email,
                password_hash=encoded,
                role="Admin",
                verification_status="Verified",
            )
            db.add(account)
            db.commit()
            return account.id
        except IntegrityError:
            db.rollback()
            raise AdminCreationError(
                "An account with this username or email already exists."
            ) from None


def main():
    try:
        username = input("Administrator username: ")
        email = input("Administrator email: ")
        # Fail closed instead of allowing getpass to fall back to echoed input.
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            password = getpass(
                "Administrator password (12-128 characters, upper/lowercase and number): "
            )
            confirmation = getpass("Confirm password: ")
        create_admin(username, email, password, confirmation)
    except AdminCreationError as exc:
        raise SystemExit(str(exc)) from None
    except GetPassWarning:
        raise SystemExit(
            "Use an interactive terminal that supports hidden password input."
        ) from None
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("Administrator creation cancelled.") from None
    except SQLAlchemyError:
        raise SystemExit(
            "Administrator creation failed. Check database access and configuration."
        ) from None
    finally:
        password = confirmation = None
    print("Administrator created. Sign in through the administrator portal.")


if __name__ == "__main__":
    main()
