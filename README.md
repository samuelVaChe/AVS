# Automated Web & API Vulnerability Auditor with Report Generation

A Python-based, automated Vulnerability Assessment tool designed to scan local web applications and APIs for common misconfigurations and vulnerabilities, generating a comprehensive PDF report of the findings.

## Features
* **Infrastructure Reconnaissance:** Leverages Nmp to identify open ports and running services.
* **API & Web Mapping:** Crawls for hidden web forms and active API endpoints (e.g., Swagger docs, REST routes).
* **Vulnerability Engine:** Actively tests for:
  * Error-Based and Boolean SQL Injection (SQLi)
  * Reflected Cross-Site Scripting (XSS)
  * Broken Object Level Authorization (BOLA/Broken API Auth)
  * Missing HTTP Security Headers (OWASP A05)
* **Automated Reporting:** Compiles findings into a styled PDF report with actionable remediation advice.

## Prerequisites
See `requirements.txt` for Python dependencies. This tool requires Nmp to be installed on the host system.

## Usage
*Note: This tool features a strict security lock and will only execute against local loopback interfaces (`127.0.0.1` / `localhost`).This repository is intended **purely for educational and portfolio purposes**. I do not condone, encourage, or support unauthorized testing or malicious exploitation of any computer system.
*

```bash
python3 avs.py
