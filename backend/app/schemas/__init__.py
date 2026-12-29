import re
from datetime import date
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    field_validator,
    model_validator,
)


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginInput(Input):
    email: EmailStr | None = None
    username: str | None = Field(default=None, min_length=3, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    portal: Literal["User", "Admin"] = "User"

    @model_validator(mode="after")
    def identifier(self):
        if (self.email is None) == (self.username is None):
            raise ValueError("Supply either email or username")
        if self.username is not None and self.portal != "Admin":
            raise ValueError("Use your email to sign in to the user portal")
        return self


def strong(value):
    if (
        len(value) < 12
        or len(value) > 128
        or not all(re.search(expr, value) for expr in [r"[A-Z]", r"[a-z]", r"[0-9]"])
    ):
        raise ValueError("Use 12–128 characters with uppercase, lowercase and a number")
    return value


class Registration(Input):
    full_name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    phone: str = Field(pattern=r"^[6-9][0-9]{9}$")
    date_of_birth: date
    address: str = Field(min_length=5, max_length=300)
    demo_identity_number: str = Field(pattern=r"^DEMO-[A-Z0-9]{6,16}$")
    password: str
    confirm_password: str
    _strength = field_validator("password")(strong)

    @field_validator("address", "full_name", mode="before")
    @classmethod
    def trim(cls, value):
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="after")
    def check(self):
        if self.password != self.confirm_password:
            raise ValueError("Passwords must match")
        if not date(1900, 1, 1) <= self.date_of_birth < date.today():
            raise ValueError("Date of birth must be in the past and after 1899")
        return self


class Review(Input):
    status: Literal["Verified", "Rejected"]
    reason: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def check(self):
        if self.status == "Rejected" and not self.reason.strip():
            raise ValueError("Provide a rejection reason")
        return self


class Account(Input):
    status: Literal["Active", "Suspended"]


class Consent(Input):
    enabled: bool


class AlertInput(Input):
    user_id: str
    description: str = Field(min_length=4, max_length=500, pattern=r"\S")
    risk_level: Literal["Low", "Medium", "High"]


Metric = Annotated[float, Field(ge=0, le=1e9, allow_inf_nan=False)]


class Sample(Input):
    typing_speed: Metric
    key_press_duration: Metric
    key_press_interval: Metric
    typing_rhythm_variation: Metric
    mouse_speed: Metric
    mouse_distance: Metric
    click_frequency: Metric
    session_duration: float = Field(gt=0, le=86400, allow_inf_nan=False)
