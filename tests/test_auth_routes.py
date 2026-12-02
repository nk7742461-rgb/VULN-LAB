import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def test_authentication_and_logout_routes_use_isolated_database():
    project_root = Path(__file__).resolve().parents[1]

    with tempfile.TemporaryDirectory() as temp_dir:
        env = os.environ.copy()
        env["DATABASE_PATH"] = str(Path(temp_dir) / "auth_test.db")
        env["APP_ENV"] = "development"
        env["SECRET_KEY"] = "isolated-test-secret-key"

        script = r"""
import re

import app as app_module
import database

app = app_module.app
app.config["TESTING"] = True

database.create_user(
    "testuser",
    "testuser@example.com",
    "StrongPassword123!"
)

user = database.get_user_by_email("testuser@example.com")
assert user is not None, "Test account was not created."

client = app.test_client()

# Unauthenticated users cannot access the dashboard.
response = client.get("/dashboard")
assert response.status_code == 302
assert "/login" in response.headers["Location"]

# Obtain a real CSRF token from the login page.
response = client.get("/login")
assert response.status_code == 200

match = re.search(
    r'name="csrf_token"\s+value="([^"]+)"',
    response.get_data(as_text=True)
)
assert match, "Login page did not provide a CSRF token."
csrf_token = match.group(1)

# Authenticate the test client without changing the real database.
with client.session_transaction() as session:
    session["user_id"] = user["id"]

# Logout must not accept GET.
response = client.get("/logout")
assert response.status_code == 405

# Logout must reject a POST without a CSRF token.
response = client.post("/logout")
assert response.status_code == 400

# Valid CSRF-protected logout must clear the session.
response = client.post(
    "/logout",
    data={"csrf_token": csrf_token}
)
assert response.status_code == 302
assert "/login" in response.headers["Location"]

with client.session_transaction() as session:
    assert "user_id" not in session

# A valid login must establish an authenticated session.
login_client = app.test_client()
response = login_client.get("/login")
match = re.search(
    r'name="csrf_token"\s+value="([^"]+)"',
    response.get_data(as_text=True)
)
assert match, "Login form CSRF token missing."

response = login_client.post(
    "/login",
    data={
        "email": "testuser@example.com",
        "password": "StrongPassword123!",
        "csrf_token": match.group(1)
    }
)
assert response.status_code == 302

with login_client.session_transaction() as session:
    assert session.get("user_id") == user["id"]

# Invalid credentials must not create an authenticated session.
failed_client = app.test_client()
response = failed_client.get("/login")
match = re.search(
    r'name="csrf_token"\s+value="([^"]+)"',
    response.get_data(as_text=True)
)
assert match, "Login form CSRF token missing."

response = failed_client.post(
    "/login",
    data={
        "email": "testuser@example.com",
        "password": "WrongPassword123!",
        "csrf_token": match.group(1)
    }
)
assert response.status_code == 200

with failed_client.session_transaction() as session:
    assert "user_id" not in session

print("AUTHENTICATION ROUTE CHECKS: PASS")
print("CSRF PROTECTION CHECKS: PASS")
print("LOGOUT SESSION CLEAR CHECK: PASS")
print("ISOLATED DATABASE CHECK: PASS")
"""

        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=project_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=60
        )

        assert result.returncode == 0, (
            "Authentication subprocess failed.\n"
            f"STDOUT:\n{result.stdout}\n"
            f"STDERR:\n{result.stderr}"
        )

        assert "AUTHENTICATION ROUTE CHECKS: PASS" in result.stdout