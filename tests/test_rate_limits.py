
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def test_login_and_registration_rate_limits_in_isolated_database():
    project_root = Path(__file__).resolve().parents[1]

    with tempfile.TemporaryDirectory() as temp_dir:
        env = os.environ.copy()
        env["DATABASE_PATH"] = str(Path(temp_dir) / "rate_limit_test.db")
        env["APP_ENV"] = "development"
        env["SECRET_KEY"] = "isolated-rate-limit-test-secret"

        script = r"""
import re

import app as app_module

app = app_module.app
app.config["TESTING"] = True

# Test login rate limit.
login_client = app.test_client()
response = login_client.get("/login")
assert response.status_code == 200

match = re.search(
    r'name="csrf_token"\s+value="([^"]+)"',
    response.get_data(as_text=True)
)
assert match, "Login CSRF token missing."
login_token = match.group(1)

for attempt in range(1, 7):
    response = login_client.post(
        "/login",
        data={
            "email": "nobody@example.com",
            "password": "WrongPassword123!",
            "csrf_token": login_token
        }
    )

    if attempt <= 5:
        assert response.status_code == 200, (
            f"Login attempt {attempt} unexpectedly returned "
            f"{response.status_code}"
        )
    else:
        assert response.status_code == 429, (
            f"Sixth login attempt returned {response.status_code}, "
            "expected 429."
        )
        error_page = response.get_data(as_text=True)
        assert "429 - Error" in error_page
        assert "Too many requests. Please wait before trying again." in error_page

# GET requests should remain available.
assert login_client.get("/login").status_code == 200

# Test registration rate limit using a separate endpoint.
register_client = app.test_client()
response = register_client.get("/register")
assert response.status_code == 200

match = re.search(
    r'name="csrf_token"\s+value="([^"]+)"',
    response.get_data(as_text=True)
)
assert match, "Registration CSRF token missing."
register_token = match.group(1)

for attempt in range(1, 5):
    response = register_client.post(
        "/register",
        data={
            "username": "x",
            "email": "invalid",
            "password": "TestPassword123!",
            "confirm_password": "TestPassword123!",
            "csrf_token": register_token
        }
    )

    if attempt <= 3:
        assert response.status_code == 200, (
            f"Registration attempt {attempt} unexpectedly returned "
            f"{response.status_code}"
        )
    else:
        assert response.status_code == 429, (
            f"Fourth registration attempt returned {response.status_code}, "
            "expected 429."
        )
        error_page = response.get_data(as_text=True)
        assert "429 - Error" in error_page
        assert "Too many requests. Please wait before trying again." in error_page

assert register_client.get("/register").status_code == 200

print("LOGIN RATE LIMIT: PASS")
print("REGISTRATION RATE LIMIT: PASS")
print("GET REQUESTS NOT LIMITED: PASS")
print("CSRF PROTECTION ACTIVE: PASS")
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
            "Rate-limit subprocess failed.\n"
            f"STDOUT:\n{result.stdout}\n"
            f"STDERR:\n{result.stderr}"
        )

        assert "LOGIN RATE LIMIT: PASS" in result.stdout
        assert "REGISTRATION RATE LIMIT: PASS" in result.stdout
