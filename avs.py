import socket
import requests
import nmap
import weasyprint
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from jinja2 import Environment, FileSystemLoader
from datetime import datetime

def is_localhost_target(target_url):
    try:
        parsed = urlparse(target_url)
        hostname = parsed.hostname
        if not hostname:
            return False
        
        # Resolve hostname to IP address
        target_ip = socket.gethostbyname(hostname)
        
        # Check against loopback addresses
        return target_ip in ["127.0.0.1", "::1"] or hostname == "localhost"
    except Exception as e:
        print(f"[!] Target resolution failed: {e}")
        return False

#Recon 
def map_web_forms(target_url):
    print(f"[*] Scanning for web forms on: {target_url}")
    forms_list = []
    
    try:
        response = requests.get(target_url, timeout=5)
        soup = BeautifulSoup(response.content, "html.parser")
        
        for form in soup.find_all("form"):
            form_details = {}
            action = form.attrs.get("action", "").lower()
            form_details["action"] = urljoin(target_url, action)
            form_details["method"] = form.attrs.get("method", "get").lower()
            inputs = []
            for input_tag in form.find_all("input"):
                input_name = input_tag.attrs.get("name")
                input_type = input_tag.attrs.get("type", "text")
                if input_name:
                    inputs.append({"name": input_name, "type": input_type})            
            form_details["inputs"] = inputs
            forms_list.append(form_details)            
    except requests.exceptions.RequestException as e:
        print(f"[!] Error connecting to {target_url}: {e}")        
    return forms_list

def map_api_endpoints(target_url):
    print(f"[*] Hunting for API endpoints on: {target_url}")
    discovered_apis = []    
    #Common paths
    docs_paths = [
        "/api-docs", "/swagger.json", "/openapi.json", 
        "/swagger-ui.html", "/api/swagger.json"
    ]    
    for path in docs_paths:
        test_url = urljoin(target_url, path)
        try:
            response = requests.get(test_url, timeout=5)
            if response.status_code == 200 and "json" in response.headers.get("Content-Type", ""):
                print(f"[+] Found API documentation at: {test_url}")
                discovered_apis.append({"type": "docs", "url": test_url})
        except requests.RequestException:
            pass

    api_routes = [
        "/api/Users", "/api/v1/users", "/rest/user/login", 
        "/api/products", "/rest/products/search"
    ]    
    for route in api_routes:
        test_url = urljoin(target_url, route)
        try:
            response = requests.get(test_url, timeout=5)
            if response.status_code in [200, 401, 403]:
                print(f"[+] Discovered active API endpoint: {test_url} (Status: {response.status_code})")
                discovered_apis.append({"type": "endpoint", "url": test_url})            
        except requests.RequestException:
            pass
            
    return discovered_apis

def scan_infrastructure(target_url):
    print(f"[*] Starting Infrastructure Scan on: {target_url}")
    parsed_url = urlparse(target_url)
    target_host = parsed_url.hostname
     
    if not target_host:
        print("[!] Invalid target URL. Cannot resolve hostname.")
        return []
        
    nm = nmap.PortScanner()
    scan_arguments = '-p 80,443,3000,5000,8080,22,3306,5432 -sV --open'    
    try:
        print(f"[*] Executing Nmap scan against {target_host} with args: {scan_arguments}")
        nm.scan(hosts=target_host, arguments=scan_arguments)        
        scan_results = [] 
        for host in nm.all_hosts():
            print(f"[+] Host: {host} ({nm[host].hostname()})")
            print(f"[+] State: {nm[host].state()}")            
            for proto in nm[host].all_protocols():
                ports = nm[host][proto].keys()
                for port in sorted(ports):
                    port_info = nm[host][proto][port]
                    state = port_info['state']
                    service = port_info['name']
                    version = port_info.get('version', 'Unknown')                    
                    print(f"    - Port: {port}/{proto} | State: {state} | Service: {service} | Version: {version}")                    
                    scan_results.append({
                        "port": port,
                        "protocol": proto,
                        "state": state,
                        "service": service,
                        "version": version
                    })                    
        return scan_results
    except Exception as e:
        print(f"[!] Error during Nmap scan: {e}")
        return []

#VA
vulnerabilities_found = []
def log_vulnerability(vuln_type, severity, endpoint, payload, details):
    print(f"\n[!] VULNERABILITY FOUND: {vuln_type}")
    print(f"    Severity: {severity} | Endpoint: {endpoint}")
    print(f"    Payload: {payload}\n    Details: {details}")    
    vulnerabilities_found.append({
        "type": vuln_type,
        "severity": severity,
        "endpoint": endpoint,
        "payload": payload,
        "details": details
    })

def test_sql_injection(base_url):
    print(f"[*] Testing for SQL Injection on {base_url}...")
    search_endpoint = urljoin(base_url, "/rest/products/search")
    sqli_payloads = [
        "'",                     
        "q') OR '1'='1--",       
        "apple'))--"             
    ]
    
    for payload in sqli_payloads:
        try:
            response = requests.get(search_endpoint, params={'q': payload}, timeout=5)
            if response.status_code == 500 and ("SQLITE_ERROR" in response.text or "SQL" in response.text):
                log_vulnerability("SQL Injection (Error-Based)", "High", search_endpoint, payload, 
                                  "Database error leaked in the HTTP response indicating poor input sanitization.")
                break 
                
            elif response.status_code == 200:
                try:
                    data = response.json().get('data', [])
                    if len(data) > 15: 
                        log_vulnerability("SQL Injection (Boolean Bypass)", "Critical", search_endpoint, payload, 
                                          "Payload successfully altered the SQL query logic to dump database records.")
                        break
                except ValueError:
                    pass
        except requests.RequestException as e:
            print(f"[!] Request failed: {e}")

def test_xss(base_url):
    print(f"[*] Testing for Reflected XSS on {base_url}...")
    search_endpoint = urljoin(base_url, "/rest/products/search")
    xss_payload = "<script>alert('VAPT_TEST')</script>"
    
    try:
        response = requests.get(search_endpoint, params={'q': xss_payload}, timeout=5)
        if xss_payload in response.text:
            log_vulnerability("Cross-Site Scripting (Reflected)", "Medium", search_endpoint, xss_payload, 
                              "Malicious JavaScript payload is reflected verbatim in the response without HTML encoding.")
    except requests.RequestException:
        pass

def test_api_auth(base_url):
    print(f"[*] Testing API Authentication Controls on {base_url}...")
    restricted_endpoint = urljoin(base_url, "/api/Users")    
    try:        
        response = requests.get(restricted_endpoint, timeout=5)  
        if response.status_code == 200:
            response_text = response.text.lower()
            if "email" in response_text or "password" in response_text or "token" in response_text:
                log_vulnerability("Broken API Authentication", "Critical", restricted_endpoint, "No Auth Header Supplied", 
                                  "Restricted endpoint returned sensitive user data (HTTP 200) without requiring authentication.")
    except requests.RequestException:
        pass

def test_security_headers(base_url):
    print(f"[*] Testing HTTP Security Headers on {base_url}...")
    required_headers = {
        "Strict-Transport-Security": ("Medium", "Missing HSTS header. Connections can be downgraded to HTTP."),
        "X-Frame-Options": ("Low", "Missing Clickjacking protection header."),
        "X-Content-Type-Options": ("Low", "Missing MIME-sniffing protection header."),
        "Content-Security-Policy": ("Medium", "Missing Content Security Policy (CSP) to restrict untrusted scripts.")
    }
    
    try:
        response = requests.get(base_url, timeout=5)
        response_headers = response.headers
        
        for header, (severity, desc) in required_headers.items():
            if header not in response_headers:
                log_vulnerability("Missing Security Header", severity, base_url, "N/A", f"{desc} Header: {header}")
    except requests.RequestException as e:
        print(f"[!] Header test failed: {e}")

#Report-PDF
def generate_pdf_report(target_url, vulnerabilities, infrastructure_results, output_filename="VAPT_Report.pdf"):
    print(f"\n[*] Generating PDF report: {output_filename}...")
    env = Environment(loader=FileSystemLoader('.'))
    template = env.get_template('report_template.html')
    
    context = {
        "target_url": target_url,
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "vulnerabilities": vulnerabilities,
        "infrastructure": infrastructure_results
    }
    
    rendered_html = template.render(context)
    
    try:
        weasyprint.HTML(string=rendered_html).write_pdf(output_filename)
        print(f"[+] Report generated successfully: {output_filename}")
        return True
    except Exception as e:
        print(f"[!] Failed to generate PDF: {e}")
        return False

if __name__ == "__main__":
    target = "http://localhost:3000" #Web app running on my localhost port 3000
    
    print("==========================================")
    print(" AUTOMATED VAPT SCANNER & REPORT GENERATOR")
    print("==========================================")
    
    if not is_localhost_target(target):
        print(f"\n[!] ABORTING SCAN: Target '{target}' is not a valid local loopback address.")
        print("[!] This tool is restricted to scanning local environments (127.0.0.1 / localhost) only.")
        exit(1)    
    infra_results = scan_infrastructure(target)
    if infra_results:
        print(f"[+] Recon complete. Found {len(infra_results)} open ports.")
    web_forms = map_web_forms(target)
    api_endpoints = map_api_endpoints(target)
    test_sql_injection(target)
    test_xss(target)
    test_api_auth(target)
    test_security_headers(target)    
    generate_pdf_report(
        target_url=target,
        vulnerabilities=vulnerabilities_found,
        infrastructure_results=infra_results,
        output_filename="VAPT_Report.pdf"
    )