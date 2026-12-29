import secrets
from fastapi.testclient import TestClient
from app.main import app
from app.models import uid

if __name__ == "__main__":
    with TestClient(app) as client:
        password = "Demo1" + secrets.token_urlsafe(16)
        data = dict(
            full_name="Alex Morgan",
            email="alex@example.org",
            phone="9876500001",
            date_of_birth="1996-03-10",
            address="14 Fictional Lane",
            demo_identity_number="DEMO-EXAMPLE1",
            password=password,
            confirm_password=password,
        )
        r = client.post(
            "/api/auth/register",
            json=data,
            headers={"x-verity-request": "1", "x-device-id": uid()},
        )
        if r.status_code == 201:
            print(
                "Fictional pending user:",
                data["email"],
                "One-time display of password:",
                password,
            )
        else:
            print(r.json()["detail"])
