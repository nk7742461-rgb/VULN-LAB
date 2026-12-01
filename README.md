🚀 **Live Website:** https://vuln-lab-uj2i.onrender.com

💻 **GitHub Repository:** https://github.com/nk7742461-rgb/VULN-LAB

# VULN LAB
### Python Vulnerability Assessment Lab

A beginner-friendly cybersecurity project built using Python and Flask to perform basic security configuration assessments on a local web application.

## About the Project

VULN LAB is an educational project designed to identify common web security configuration issues and generate security assessment reports.

It provides a dashboard, scan history, individual scan details, and downloadable PDF, Excel, and CSV reports.

## Features

- Security assessment of a local web application
- HTTPS configuration check
- HTTP redirect check
- Server information disclosure check
- HSTS header check
- Content-Security-Policy check
- X-Frame-Options check
- X-Content-Type-Options check
- Cookie security checks
- LOW, MEDIUM, and HIGH risk classification
- Dashboard with security statistics
- Scan history with search and filters
- Individual scan details
- PDF security reports
- Excel reports
- CSV export
- SQLite database integration
- Error handling

## Technologies Used

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript
- ReportLab
- OpenPyXL

## Project Structure

```text
Vulnerable Assessment Lab/
│
├── static/
├── templates/
│   ├── dashboard.html
│   ├── history.html
│   └── scan_details.html
│
├── reports/
├── app.py
├── scanner.py
├── database.py
├── report_generator.py
├── excel_report.py
├── requirements.txt
└── README.md
```

## Installation and Setup

### 1. Clone the Repository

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

For Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the Application

```bash
python app.py
```

### 7. Open in Browser

```text
http://127.0.0.1:5000
```

## Report Generation

VULN LAB supports:

- PDF reports
- Excel reports
- CSV scan history export

## Disclaimer

This project is developed for educational purposes and local security configuration assessment.

The scanner provides basic security observations and does not guarantee detection of every vulnerability.

Only assess systems that you own or have explicit permission to test.

---

**Project:** VULN LAB  
**Category:** Cybersecurity / Vulnerability Assessment  
**Framework:** Flask  
**Language:** Python
