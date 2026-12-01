import requests
from datetime import datetime
from urllib.parse import urlparse


TARGET_URL = "https://vuln-lab-uj2i.onrender.com"

def run_security_assessment():
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    results = []

    parsed_url = urlparse(TARGET_URL)

    
    # HTTPS Detection
    if parsed_url.scheme == "https":
        results.append({
            "name": "HTTPS Encryption",
            "status": "PASS",
            "details": "Target is using HTTPS encryption."
        })
    else:
        results.append({
            "name": "HTTPS Encryption",
            "status": "WARNING",
            "details": "Target uses HTTP instead of HTTPS."
        })

    try:
        response = requests.get(TARGET_URL, timeout=5)

        
        # HTTP Redirect Detection
        if response.history:
            results.append({
                "name": "HTTP Redirect",
                "status": "PASS",
                "details": "HTTP redirect was detected."
            })
        else:
            results.append({
                "name": "HTTP Redirect",
                "status": "INFO",
                "details": "No HTTP redirect was detected."
            })

        
        # Server Information Disclosure
        server_info = response.headers.get("Server")

        if server_info:
            results.append({
                "name": "Server Information Disclosure",
                "status": "WARNING",
                "details": "Server header is exposed: " + server_info
            })
        else:
            results.append({
                "name": "Server Information Disclosure",
                "status": "PASS",
                "details": "Server header information is not exposed."
            })

        
        # HSTS Detection
        if "Strict-Transport-Security" in response.headers:
            results.append({
                "name": "HSTS Security",
                "status": "PASS",
                "details": "Strict-Transport-Security header is present."
            })
        else:
            results.append({
                "name": "HSTS Security",
                "status": "WARNING",
                "details": "Strict-Transport-Security header is missing."
            })

       
        headers_to_check = [
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options"
        ]

        for header in headers_to_check:

            if header in response.headers:
                results.append({
                    "name": header,
                    "status": "PASS",
                    "details": header + " header is present."
                })
            else:
                results.append({
                    "name": header,
                    "status": "WARNING",
                    "details": header + " header is missing."
                })

        cookie = response.headers.get("Set-Cookie", "")


        cookie_flags = [
            "HttpOnly",
            "Secure",
            "SameSite"
        ]

        for flag in cookie_flags:

            if flag.lower() in cookie.lower():
                results.append({
                    "name": flag,
                    "status": "PASS",
                    "details": flag + " cookie attribute is present."
                })
            else:
                results.append({
                    "name": flag,
                    "status": "WARNING",
                    "details": flag + " cookie attribute is missing."
                })

        # Risk Classification
        issues = sum(
            1 for item in results
            if item["status"] == "WARNING"
        )

        if issues <= 2:
            risk_level = "LOW"
        elif issues <= 5:
            risk_level = "MEDIUM"
        else:
            risk_level = "HIGH"

        return {
            "success": True,
            "status_code": response.status_code,
            "status_message": response.reason,
            "scan_time": scan_time,
            "results": results,
            "issues": issues,
            "risk_level": risk_level
        }
    except requests.exceptions.RequestException:
        return {
            "success": False,
            "error": "Could not connect to local application.",
            "results": [],
            "issues": 0,
            "risk_level": "UNKNOWN"
        }


if __name__ == "__main__":
    assessment = run_security_assessment()
    print(assessment)
    print("RISK LEVEL:", assessment.get("risk_level"))