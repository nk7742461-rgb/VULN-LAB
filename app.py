
import csv
import hashlib
import smtplib
import ssl
from email.message import EmailMessage
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3

from datetime import timedelta, timezone
from urllib.parse import urlsplit
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for
)

from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_limiter import Limiter
from flask_limiter.errors import RateLimitExceeded
from flask_limiter.util import get_remote_address

from werkzeug.security import check_password_hash

from database import (
    init_db,
    create_user,
    get_user_by_email,
    create_password_reset_token,
    get_password_reset_user,
    complete_password_reset,
    get_user_by_id,
    verify_user_password,
    add_website,
    get_user_websites,
    get_website_by_id,
    update_website,
    delete_website,
    get_scan_history,
    get_scan_statistics,
    export_scan_history,
    get_scan_by_id,
    save_scan
)

from modules.safe_scanner import run_safe_assessment

from report_generator import generate_pdf_report

from excel_report import (
    generate_excel_report,
    generate_individual_excel_report
)

from datetime import datetime


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()

if APP_ENV not in ("development", "production"):
    raise RuntimeError(
        "APP_ENV must be either 'development' or 'production'."
    )

SECRET_KEY = os.environ.get("SECRET_KEY")

if not SECRET_KEY:
    if APP_ENV == "production":
        raise RuntimeError(
            "SECRET_KEY environment variable is required in production."
        )

    # Development-only key. Sessions will reset after restarting the app.
    SECRET_KEY = secrets.token_hex(32)
    logging.warning(
        "Using temporary development SECRET_KEY. "
        "Set a persistent SECRET_KEY before deployment."
    )

app.config.update(
    SECRET_KEY=SECRET_KEY,

    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=(APP_ENV == "production"),
    SESSION_COOKIE_SAMESITE="Lax",

    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),

    MAX_CONTENT_LENGTH=1024 * 1024
)

# Enable CSRF protection on all POST requests.
csrf = CSRFProtect(app)

# --------------------------------------------------
# AUTHENTICATION RATE LIMITING
# --------------------------------------------------

RATE_LIMIT_STORAGE_URI = os.environ.get("RATE_LIMIT_STORAGE_URI")

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=RATE_LIMIT_STORAGE_URI or "memory://",
    headers_enabled=True
)

logging.basicConfig(level=logging.ERROR)

# Initialize database.
init_db()


# --------------------------------------------------
# WEBSITE URL VALIDATION
# --------------------------------------------------

def validate_website_url(value):
    """Validate URL syntax without making any network requests."""

    if not isinstance(value, str):
        raise ValueError("Website URL must be text.")

    value = value.strip()

    if not value or len(value) > 2048:
        raise ValueError("Website URL is empty or too long.")

    if any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("Website URL contains invalid whitespace.")

    if "\\" in value:
        raise ValueError("Backslashes are not allowed in website URLs.")

    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ValueError("Website URL is malformed.")

    if scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")

    if not hostname:
        raise ValueError("Website URL must contain a hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing login credentials are not allowed.")

    expected_port = 80 if scheme == "http" else 443

    if port is not None and port != expected_port:
        raise ValueError("Only standard HTTP and HTTPS ports are allowed.")

    hostname = hostname.rstrip(".").lower()

    if not hostname or hostname == "localhost":
        raise ValueError("Localhost addresses are not allowed.")

    blocked_suffixes = (
        ".localhost",
        ".local",
        ".internal",
        ".test",
        ".invalid",
        ".example"
    )

    if hostname.endswith(blocked_suffixes):
        raise ValueError("Local or reserved hostnames are not allowed.")

    # Reject non-public IP addresses.
    try:
        address = ipaddress.ip_address(hostname)

        if not address.is_global:
            raise ValueError("Private or non-public IP addresses are not allowed.")

    except ValueError as error:
        if "Private or non-public" in str(error):
            raise

        # Not an IP address: validate it as a domain name.
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("Website hostname is invalid.")

        if len(ascii_hostname) > 253:
            raise ValueError("Website hostname is too long.")

        labels = ascii_hostname.split(".")

        if len(labels) < 2:
            raise ValueError("A public domain name is required.")

        label_pattern = re.compile(
            r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
        )

        if not all(label_pattern.fullmatch(label) for label in labels):
            raise ValueError("Website hostname is invalid.")

        if not any(char.isalpha() for char in labels[-1]):
            raise ValueError("Website domain suffix is invalid.")

    return value


# --------------------------------------------------
# ERROR RESPONSE
# --------------------------------------------------

def error_response(message, status_code):

    from markupsafe import escape

    safe_message = escape(message)

    html = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>VULN LAB - Error</title>

        <style>
            body {{
                background: #0b1120;
                color: #e2e8f0;
                font-family: Arial, sans-serif;
                text-align: center;
                padding: 100px 20px;
            }}

            h1 {{
                color: #f87171;
            }}

            a {{
                color: #38bdf8;
                text-decoration: none;
            }}
        </style>
    </head>

    <body>
        <h1>{status_code} - Error</h1>
        <p>{safe_message}</p>
        <a href="/">Back to Home</a>
    </body>
    </html>
    """

    return html, status_code


# --------------------------------------------------
# AUTHENTICATION DECORATOR
# --------------------------------------------------

def login_required(view_function):

    @wraps(view_function)
    def wrapped_view(*args, **kwargs):

        user_id = session.get("user_id")

        if not user_id:
            flash("Please sign in to continue.", "error")
            return redirect(url_for("login"))

        user = get_user_by_id(user_id)

        if not user or not user.get("is_active"):
            session.clear()
            flash("Your session is no longer valid. Please sign in again.", "error")
            return redirect(url_for("login"))

        g.current_user = user

        return view_function(*args, **kwargs)

    return wrapped_view


# --------------------------------------------------
# HOME
# --------------------------------------------------

@app.route("/")
def home():

    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>VULN LAB</title>

        <style>
            body {
                background: #080f1e;
                color: #e2e8f0;
                font-family: Arial, sans-serif;
                text-align: center;
                padding: 100px 20px;
            }

            h1 {
                font-size: 38px;
            }

            span {
                color: #38bdf8;
            }

            a {
                display: inline-block;
                margin: 12px;
                padding: 13px 24px;
                border-radius: 8px;
                background: #0284c7;
                color: white;
                text-decoration: none;
            }
        </style>
    </head>

    <body>
        <h1>VULN <span>LAB</span></h1>
        <p>Website Security Assessment Platform</p>

        <a href="/login">Sign In</a>
        <a href="/register">Create Account</a>
        <a href="/about">About</a>
    </body>
    </html>
    """


# --------------------------------------------------
# ABOUT
# --------------------------------------------------

@app.route("/about")
def about():

    return """
    <h2>About VULN LAB</h2>
    <p>
        VULN LAB is a learning-focused website security
        assessment platform.
    </p>
    <p>
        Security assessments are intended only for websites
        owned by the user or assessed with explicit permission.
    </p>
    <a href="/">Home</a>
    """


# --------------------------------------------------

def send_password_reset_email(recipient, token):
    mail_username = os.environ.get("MAIL_USERNAME", "").strip()
    mail_password = os.environ.get("MAIL_APP_PASSWORD", "").replace(" ", "")
    sender = os.environ.get("MAIL_DEFAULT_SENDER", mail_username).strip()

    if not mail_username or not mail_password or not sender:
        logging.error("Password reset email is not configured.")
        return False

    base_url = os.environ.get("APP_BASE_URL", "").strip().rstrip("/")
    if not base_url:
        base_url = request.url_root.rstrip("/")

    reset_path = url_for("reset_password", token=token)
    reset_url = base_url + reset_path

    message = EmailMessage()
    message["Subject"] = "Reset your VULN-LAB password"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "We received a request to reset your VULN-LAB password.\n\n"
        f"Use this one-time link within 30 minutes:\n{reset_url}\n\n"
        "If you did not request this, you can ignore this email."
    )

    context = ssl.create_default_context()

    with smtplib.SMTP_SSL(
        "smtp.gmail.com", 465, context=context, timeout=15
    ) as smtp:
        smtp.login(mail_username, mail_password)
        smtp.send_message(message)

    return True


@app.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("3 per hour", methods=["POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()

        if len(email) <= 254 and email:
            try:
                user = get_user_by_email(email)

                if user and user["is_active"]:
                    token = secrets.token_urlsafe(32)
                    token_hash = hashlib.sha256(
                        token.encode("utf-8")
                    ).hexdigest()

                    expires_at = (
                        datetime.now(timezone.utc) + timedelta(minutes=30)
                    ).isoformat(timespec="seconds")

                    create_password_reset_token(
                        user["id"], token_hash, expires_at
                    )

                    try:
                        send_password_reset_email(email, token)
                    except Exception:
                        logging.exception("Password reset email delivery failed")

            except Exception:
                logging.exception("Forgot password request failed")

        flash(
            "If an account exists for that email, a password reset link "
            "will be sent shortly.",
            "success"
        )
        return redirect(url_for("forgot_password"))

    return render_template("forgot_password.html")


@app.route("/reset-password/<token>", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def reset_password(token):
    if not isinstance(token, str) or len(token) > 200:
        return render_template("reset_password.html", invalid=True)

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    user = get_password_reset_user(token_hash)

    if user is None:
        return render_template("reset_password.html", invalid=True)

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(password) < 12:
            flash("Password must contain at least 12 characters.", "error")
        elif len(password) > 128:
            flash("Password must not exceed 128 characters.", "error")
        elif password != confirm_password:
            flash("Passwords do not match.", "error")
        elif complete_password_reset(token_hash, password):
            flash(
                "Your password has been reset. Please sign in.",
                "success"
            )
            return redirect(url_for("login"))
        else:
            return render_template("reset_password.html", invalid=True)

    return render_template("reset_password.html", invalid=False)


# REGISTRATION
# --------------------------------------------------

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("3 per hour", methods=["POST"])
def register():

    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        # Username validation.
        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
            flash(
                "Username must contain 3-30 letters, numbers or underscores.",
                "error"
            )
            return render_template("register.html")

        # Email validation.
        if (
            len(email) > 254
            or not re.fullmatch(
                r"[^@\s]+@[^@\s]+\.[^@\s]+",
                email
            )
        ):
            flash("Please enter a valid email address.", "error")
            return render_template("register.html")

        # Password validation.
        if len(password) < 12 or len(password) > 128:
            flash(
                "Password must contain between 12 and 128 characters.",
                "error"
            )
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        try:

            create_user(
                username,
                email,
                password
            )

            flash(
                "Account created successfully. You can now sign in.",
                "success"
            )

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            flash(
                "That username or email address is already registered.",
                "error"
            )

            return render_template("register.html")

        except Exception:

            logging.exception("Registration error")

            flash(
                "Unable to create your account. Please try again.",
                "error"
            )

            return render_template("register.html")

    return render_template("register.html")


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():

    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter your email and password.", "error")
            return render_template("login.html")

        try:

            user = verify_user_password(email, password)

            if user is None:
                flash(
                    "Invalid email or password.",
                    "error"
                )
                return render_template("login.html")

            # Start a fresh authenticated session.
            session.clear()

            session["user_id"] = user["id"]
            session.permanent = True

            flash(
                "Welcome back! You are now signed in.",
                "success"
            )

            return redirect(url_for("dashboard"))

        except Exception:

            logging.exception("Login error")

            flash(
                "Unable to sign in right now. Please try again.",
                "error"
            )

            return render_template("login.html")

    return render_template("login.html")


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()

    flash(
        "You have been signed out successfully.",
        "success"
    )

    return redirect(url_for("login"))


# --------------------------------------------------
# WEBSITE MANAGEMENT
# --------------------------------------------------

@app.route("/websites/add", methods=["POST"])
@login_required
def add_website_route():

    name = request.form.get("name", "").strip()
    url = request.form.get("url", "").strip()

    try:
        validated_url = validate_website_url(url)

        add_website(
            g.current_user["id"],
            name,
            validated_url
        )

        flash("Website added successfully.", "success")

    except ValueError as error:
        flash(str(error), "error")

    except sqlite3.IntegrityError:
        flash("This website URL is already registered in your account.", "error")

    except Exception:
        logging.exception("Add website error")
        flash("Unable to add this website. Please try again.", "error")

    return redirect(url_for("dashboard"))


# DASHBOARD
# --------------------------------------------------


@app.route("/websites/<int:website_id>/edit", methods=["POST"])
@login_required
def edit_website_route(website_id):
    user_id = g.current_user["id"]

    website = get_website_by_id(website_id, user_id)
    if website is None:
        flash("Website not found in your account.", "error")
        return redirect(url_for("dashboard"))

    name = request.form.get("name", "").strip()
    url = request.form.get("url", "").strip()

    try:
        validated_url = validate_website_url(url)
        updated = update_website(
            website_id,
            user_id,
            name,
            validated_url
        )

        if updated:
            flash("Website updated successfully.", "success")
        else:
            flash("Website could not be updated.", "error")

    except ValueError as error:
        flash(str(error), "error")
    except sqlite3.IntegrityError:
        flash("This URL is already registered in your account.", "error")
    except Exception:
        logging.exception("Edit website error")
        flash("Unable to update this website. Please try again.", "error")

    return redirect(url_for("dashboard"))


@app.route("/websites/<int:website_id>/delete", methods=["POST"])
@login_required
def delete_website_route(website_id):
    user_id = g.current_user["id"]

    website = get_website_by_id(website_id, user_id)
    if website is None:
        flash("Website not found in your account.", "error")
        return redirect(url_for("dashboard"))

    try:
        deleted = delete_website(website_id, user_id)

        if deleted:
            flash(
                "Website deleted. Existing scan history has been preserved.",
                "success"
            )
        else:
            flash("Website could not be deleted.", "error")

    except Exception:
        logging.exception("Delete website error")
        flash("Unable to delete this website. Please try again.", "error")

    return redirect(url_for("dashboard"))


@app.route("/dashboard")
@login_required
def dashboard():

    try:

        user_id = g.current_user["id"]

        statistics = get_scan_statistics(user_id)
        websites = get_user_websites(user_id)

        return render_template(
            "dashboard.html",

            total_scans=statistics["total_scans"],
            total_issues=statistics["total_issues"],
            risk_counts=statistics["risk_counts"],
            websites=websites,

            assessment=None,

            current_user=g.current_user
        )

    except Exception:

        logging.exception("Dashboard error")

        return error_response(
            "Unable to load your dashboard.",
            500
        )


# --------------------------------------------------
# SECURITY SCAN
# --------------------------------------------------

@app.route("/scan", methods=["POST"])
@login_required
@limiter.limit("3 per minute", methods=["POST"])
def scan():

    user_id = g.current_user["id"]

    # Require explicit authorization for every assessment.
    if request.form.get("authorization") != "yes":
        flash(
            "Confirm that you own this website or have explicit permission.",
            "error"
        )
        return redirect(url_for("dashboard"))

    website_id_raw = request.form.get("website_id", "").strip()

    if not website_id_raw.isdigit() or int(website_id_raw) <= 0:
        flash("Please select a valid registered website.", "error")
        return redirect(url_for("dashboard"))

    website_id = int(website_id_raw)

    try:
        # Fetch the target only from the authenticated user's database.
        website = get_website_by_id(website_id, user_id)

        if website is None:
            flash("Registered website was not found.", "error")
            return redirect(url_for("dashboard"))

        assessment = run_safe_assessment(website["url"])

        if not isinstance(assessment, dict) or not assessment.get("success"):
            message = (
                assessment.get("error", "The assessment could not be completed.")
                if isinstance(assessment, dict)
                else "The assessment could not be completed."
            )
            logging.warning(
                "Security assessment failed for website_id=%s: %s",
                website_id,
                message
            )
            flash(str(message), "error")
            return redirect(url_for("dashboard"))

        scan_id = save_scan(
            assessment,
            user_id,
            website_id
        )

        flash("Security assessment completed successfully.", "success")

        return redirect(
            url_for("scan_details", scan_id=scan_id)
        )

    except Exception:
        logging.exception("Security scan route error")
        return error_response(
            "Unable to complete this security assessment.",
            500
        )


# --------------------------------------------------
# DOWNLOAD LATEST USER PDF REPORT
# --------------------------------------------------

@app.route("/download-report")
@login_required
def download_report():

    try:
        user_id = g.current_user["id"]

        history_data = get_scan_history(user_id)

        if not history_data:
            return error_response(
                "No assessment history is available.",
                404
            )

        latest_scan_id = history_data[0]["id"]

        scan = get_scan_by_id(latest_scan_id, user_id)

        if scan is None:
            return error_response(
                "Scan record not found.",
                404
            )

        file_path = generate_pdf_report(scan)

        return send_file(
            file_path,
            as_attachment=True,
            download_name="VULN_LAB_Complete_Assessment_Report.pdf"
        )

    except Exception:
        logging.exception("PDF report error")

        return error_response(
            "Unable to generate PDF report.",
            500
        )


# --------------------------------------------------
# USER SCAN HISTORY
# --------------------------------------------------

@app.route("/history")
@login_required
def history():

    try:

        user_id = g.current_user["id"]

        history_data = get_scan_history(user_id)

        return render_template(
            "history.html",
            history=history_data,
            current_user=g.current_user
        )

    except Exception:

        logging.exception("Scan history error")

        return error_response(
            "Unable to load your scan history.",
            500
        )


# --------------------------------------------------
# INDIVIDUAL SCAN DETAILS
# --------------------------------------------------

@app.route("/scan-details/<int:scan_id>")
@login_required
def scan_details(scan_id):

    try:

        user_id = g.current_user["id"]

        scan = get_scan_by_id(scan_id, user_id)

        if scan is None:
            abort(404)

        return render_template(
            "scan_details.html",
            scan=scan,
            current_user=g.current_user
        )

    except Exception as error:

        if error.__class__.__name__ == "NotFound":
            raise

        logging.exception("Scan details error")

        return error_response(
            "Unable to load scan details.",
            500
        )


# --------------------------------------------------
# INDIVIDUAL PDF REPORT
# --------------------------------------------------

@app.route("/download-scan-report/<int:scan_id>")
@login_required
def download_scan_report(scan_id):

    try:

        user_id = g.current_user["id"]

        scan = get_scan_by_id(scan_id, user_id)

        if scan is None:
            abort(404)

        file_path = generate_pdf_report(scan)

        return send_file(
            file_path,
            as_attachment=True,
            download_name=f"Security_Report_Scan_{scan_id}.pdf"
        )

    except Exception as error:

        if error.__class__.__name__ == "NotFound":
            raise

        logging.exception("Individual PDF report error")

        return error_response(
            "Unable to generate individual PDF report.",
            500
        )


# --------------------------------------------------
# EXPORT USER SCAN HISTORY TO CSV
# --------------------------------------------------

def safe_csv_value(value):
    """Prevent spreadsheet formula injection in CSV exports."""

    if value is None:
        return ""

    if isinstance(value, (int, float, bool)):
        return value

    text = str(value)
    first_non_whitespace = text.lstrip()

    if first_non_whitespace.startswith(("=", "+", "-", "@")):
        return "'" + text

    return text


@app.route("/export-csv")
@login_required
def export_csv():

    try:

        user_id = g.current_user["id"]

        history_data = export_scan_history(user_id)

        output = io.StringIO()
        writer = csv.writer(output)

        security_checks = []

        for row in history_data:

            try:
                results = json.loads(row[5]) if row[5] else []

                if not isinstance(results, list):
                    results = []

            except (json.JSONDecodeError, TypeError):
                results = []

            for item in results:

                if not isinstance(item, dict):
                    continue

                check_name = item.get("name")

                if isinstance(check_name, str) and check_name:
                    if check_name not in security_checks:
                        security_checks.append(check_name)

        writer.writerow(["VULNERABILITY ASSESSMENT LAB"])
        writer.writerow(["User Scan History Report"])

        writer.writerow([
            "Report Generated:",
            datetime.now().strftime("%d-%m-%Y %H:%M:%S")
        ])

        writer.writerow([
            "Total Scans:",
            len(history_data)
        ])

        writer.writerow([])

        risk_summary = {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0
        }

        for row in history_data:

            risk_level = row[4]

            if risk_level in risk_summary:
                risk_summary[risk_level] += 1

        writer.writerow(["Risk Summary"])
        writer.writerow(["Risk Level", "Total Scans"])

        writer.writerow(["LOW", risk_summary["LOW"]])
        writer.writerow(["MEDIUM", risk_summary["MEDIUM"]])
        writer.writerow(["HIGH", risk_summary["HIGH"]])

        writer.writerow([])

        writer.writerow([
            "Scan ID",
            "Scan Time",
            "HTTP Status",
            "Issues",
            "Risk Level"
        ] + [
            safe_csv_value(check)
            for check in security_checks
        ])

        for row in history_data:

            try:

                results = json.loads(row[5]) if row[5] else []

                if not isinstance(results, list):
                    results = []

            except (json.JSONDecodeError, TypeError):
                results = []

            result_map = {
                item.get("name"): item.get("status", "")
                for item in results
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("name"), str)
                    and item.get("name")
                )
            }

            csv_values = list(row[:5]) + [
                result_map.get(check, "")
                for check in security_checks
            ]

            writer.writerow([
                safe_csv_value(value)
                for value in csv_values
            ])

        csv_data = io.BytesIO(
            output.getvalue().encode("utf-8-sig")
        )

        return send_file(
            csv_data,
            mimetype="text/csv",
            as_attachment=True,
            download_name="scan_history.csv"
        )

    except Exception:

        logging.exception("CSV export error")

        return error_response(
            "Unable to export your CSV report.",
            500
        )


# --------------------------------------------------
# EXPORT USER SCAN HISTORY TO EXCEL
# --------------------------------------------------

@app.route("/export-excel")
@login_required
def export_excel():

    try:

        user_id = g.current_user["id"]

        history_data = export_scan_history(user_id)

        file_path = generate_excel_report(history_data)

        return send_file(
            file_path,
            as_attachment=True,
            download_name="Security_Scan_History.xlsx"
        )

    except Exception:

        logging.exception("Excel export error")

        return error_response(
            "Unable to generate your Excel report.",
            500
        )


# --------------------------------------------------
# INDIVIDUAL EXCEL REPORT
# --------------------------------------------------

@app.route("/download-scan-excel/<int:scan_id>")
@login_required
def download_scan_excel(scan_id):

    try:

        user_id = g.current_user["id"]

        scan = get_scan_by_id(scan_id, user_id)

        if scan is None:
            abort(404)

        file_path = generate_individual_excel_report(scan)

        return send_file(
            file_path,
            as_attachment=True,
            download_name=f"Security_Report_Scan_{scan_id}.xlsx"
        )

    except Exception as error:

        if error.__class__.__name__ == "NotFound":
            raise

        logging.exception("Individual Excel report error")

        return error_response(
            "Unable to generate your individual Excel report.",
            500
        )


# --------------------------------------------------
# CSRF ERROR HANDLER
# --------------------------------------------------

@app.errorhandler(CSRFError)
def handle_csrf_error(error):

    return error_response(
        "Your form session expired or the security token is invalid. Please reload the page and try again.",
        400
    )


# --------------------------------------------------
# RATE LIMIT ERROR HANDLER
# --------------------------------------------------

@app.errorhandler(RateLimitExceeded)
def handle_rate_limit_error(error):

    return error_response(
        "Too many requests. Please wait before trying again.",
        429
    )


# --------------------------------------------------
# 404 ERROR HANDLER
# --------------------------------------------------

@app.errorhandler(404)
def page_not_found(error):

    return error_response(
        "The requested page could not be found.",
        404
    )


# --------------------------------------------------
# 500 ERROR HANDLER
# --------------------------------------------------

@app.errorhandler(500)
def internal_server_error(error):

    logging.exception("Internal server error")

    return error_response(
        "Something went wrong on the server.",
        500
    )


# --------------------------------------------------
# APPLICATION START
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
