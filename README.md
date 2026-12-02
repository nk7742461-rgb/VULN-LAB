# VULN LAB
## Python Vulnerability Assessment Lab

VULN LAB is an educational cybersecurity web application built using Python and Flask. It is designed to help users understand web security assessment, vulnerability reporting, user authentication and website management.

**GitHub Repository:** https://github.com/nk7742461-rgb/VULN-LAB

**Live Application:** https://vuln-lab-phase2.onrender.com
---

## Project Status

Phase 2 development introduces multi-user accounts, authentication and website management.

**Note:** Active scanning is temporarily disabled while additional URL safety protections are being implemented and tested.

## Features

### 1. User Authentication
- User registration and login
- Secure password hashing
- Session-based authentication
- CSRF protection
- User-specific access control

### 2. Website Management
- Add websites
- Edit website details
- Delete websites
- Website ownership validation
- HTTP and HTTPS URL syntax validation

### 3. Dashboard
- User-specific dashboard
- Website management section
- Scan history overview
- Security statistics
- Risk-level summary

### 4. Assessment Reports
- PDF report generation
- Excel report generation
- CSV export
- Individual scan details
- Scan history management

### 5. Security Features
- Password hashing using Werkzeug
- CSRF protection using Flask-WTF
- Session cookie security settings
- Private and localhost IP literal rejection
- Restricted URL schemes and ports
- Database ownership checks
- Request size limits

**Important:** Static URL validation alone does not prevent SSRF. DNS resolution, redirect-hop validation, DNS revalidation, timeouts and response limits must be implemented and tested before scanning is enabled.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web framework |
| Flask-WTF | CSRF protection |
| Werkzeug | Password hashing and security |
| SQLite | Database |
| Requests | HTTP requests |
| HTML | Webpage structure |
| CSS | User interface styling |
| JavaScript | Frontend interactions |
| ReportLab | PDF reports |
| OpenPyXL | Excel reports |
| Gunicorn | Production WSGI server |

## Project Structure

```text
VULN-LAB/
|
|-- templates/
|   |-- dashboard.html
|   |-- history.html
|   |-- scan_details.html
|   |-- login.html
|   |-- register.html
|
|-- reports/
|
|-- app.py
|-- database.py
|-- scanner.py
|-- report_generator.py
|-- excel_report.py
|-- requirements.txt
|-- Procfile
|-- .gitignore
|-- README.md
```

## Installation and Setup

### 1. Clone Repository

```bash
git clone https://github.com/nk7742461-rgb/VULN-LAB.git
```

### 2. Open Project Folder

```bash
cd VULN-LAB
```

### 3. Create Virtual Environment

```bash
python -m venv .venv
```

### 4. Activate Virtual Environment

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 6. Configure Development Secret Key

```powershell
$env:SECRET_KEY = "replace-with-a-long-random-secret"
```

### 7. Run Application

```bash
python app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

Register an account to access the dashboard.

## Database Information

VULN LAB uses SQLite for application data storage.

The database location can be configured through the `DATABASE_PATH` environment variable.

Legacy scan records without a user assignment remain unassigned. They are not automatically transferred to new user accounts.

## Production Deployment

Before production deployment, the following tasks must be completed:

1. Configure a persistent and strong `SECRET_KEY`.
2. Configure persistent database storage.
3. Set `APP_ENV=production`.
4. Configure HTTPS and secure session cookies.
5. Complete DNS resolution and redirect validation.
6. Implement SSRF protections and revalidation.
7. Add appropriate rate and concurrency limits.
8. Test authentication and ownership restrictions.
9. Complete security and compatibility testing.

SQLite is suitable for this project's current development scope. Its concurrency and scaling limitations should be considered before expanding usage.

## Responsible Use

VULN LAB is an educational cybersecurity project.

Only assess websites and systems that you own or have explicit permission to test.

The application does not guarantee detection of every security vulnerability and has not undergone an independent security audit.

## Project Information

- **Project Name:** VULN LAB
- **Project Type:** Cybersecurity Web Application
- **Language:** Python
- **Framework:** Flask
- **Database:** SQLite
- **Interface:** HTML, CSS and JavaScript
- **Current Stage:** Phase 2 Development and Testing

---

**Developed as an educational cybersecurity learning project.**
