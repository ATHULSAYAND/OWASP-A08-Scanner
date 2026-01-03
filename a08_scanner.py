#!/usr/bin/env python3
"""
OWASP A08: Software and Data Integrity Failures Scanner
Author: Security Tools Series
License: MIT
Description: Tests for insecure deserialization, unsigned updates, and CI/CD pipeline vulnerabilities
"""

import requests
import argparse
import json
import re
import hashlib
import base64
from urllib.parse import urlparse, urljoin
from datetime import datetime
from typing import List, Dict
import sys

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'

class IntegrityFailureScanner:
    def __init__(self, target_url: str, verbose: bool = False):
        self.target_url = target_url.rstrip('/')
        self.parsed_url = urlparse(target_url)
        self.verbose = verbose
        self.results = []
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
        })

    def print_banner(self):
        banner = f"""
{Colors.CYAN}╔═══════════════════════════════════════════════════════════╗
║   OWASP A08: Software & Data Integrity Failures v1.0     ║
║        Deserialization & Update Security Testing          ║
╚═══════════════════════════════════════════════════════════╝{Colors.END}
{Colors.WARNING}[!] Educational purposes only - Test only authorized systems{Colors.END}
"""
        print(banner)

    def log(self, message: str, level: str = "INFO"):
        timestamp = datetime.now().strftime("%H:%M:%S")
        colors = {
            "INFO": Colors.BLUE,
            "SUCCESS": Colors.GREEN,
            "WARNING": Colors.WARNING,
            "ERROR": Colors.FAIL
        }
        print(f"[{timestamp}] {colors.get(level, '')}{message}{Colors.END}")

    def test_insecure_deserialization(self) -> List[Dict]:
        """Test for insecure deserialization vulnerabilities"""
        self.log("Testing for insecure deserialization", "INFO")
        vulnerabilities = []
        
        # Common deserialization endpoints
        test_endpoints = [
            '/api/deserialize',
            '/api/unserialize',
            '/deserialize',
            '/unserialize',
            '/api/object',
            '/load',
            '/api/load',
        ]
        
        # Serialized payload patterns
        serialized_payloads = [
            # PHP serialization
            'O:8:"stdClass":0:{}',
            'a:1:{i:0;s:4:"test";}',
            # Python pickle (base64 encoded)
            'gASVDgAAAAAAAACMCmJ1aWx0aW5zlIwEZGljdJSTlCmBlC4=',
            # Java serialization
            'rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAx3CAAAABAAAAABdAAEdGVzdHEAfgADcQB+AAR4',
            # .NET serialization
            'AAEAAAD/////AQAAAAAAAAAMAgAAAE1TeXN0ZW0sIFZlcnNpb249NC4wLjAuMCwgQ3VsdHVyZT1uZXV0cmFsLCBQdWJsaWNLZXlUb2tlbj1iNzdhNWM1NjE5MzRlMDg5BQEAAAA=',
        ]
        
        for endpoint in test_endpoints:
            url = urljoin(self.target_url, endpoint)
            
            for payload in serialized_payloads:
                try:
                    # Test POST with serialized data
                    resp = self.session.post(
                        url,
                        data={'data': payload},
                        timeout=5
                    )
                    
                    # Check for error messages indicating deserialization
                    deser_errors = [
                        'unserialize',
                        'pickle',
                        'ObjectInputStream',
                        'BinaryFormatter',
                        'deserialization',
                        'unmarshalling',
                        '__wakeup',
                        'readObject',
                    ]
                    
                    if any(error in resp.text for error in deser_errors):
                        vuln = {
                            "type": "Insecure Deserialization",
                            "severity": "CRITICAL",
                            "url": url,
                            "endpoint": endpoint,
                            "detail": "Endpoint processes serialized data without validation",
                            "evidence": next((e for e in deser_errors if e in resp.text), ""),
                            "recommendation": "Avoid deserializing untrusted data or use safe alternatives"
                        }
                        vulnerabilities.append(vuln)
                        self.log(f"Insecure deserialization found: {endpoint}", "WARNING")
                        break
                        
                except requests.exceptions.RequestException as e:
                    if self.verbose:
                        self.log(f"Request failed for {endpoint}: {str(e)}", "ERROR")
        
        return vulnerabilities

    def test_missing_integrity_checks(self) -> List[Dict]:
        """Test for missing file integrity checks"""
        self.log("Testing for missing integrity checks", "INFO")
        vulnerabilities = []
        
        # Common download/update endpoints
        test_endpoints = [
            '/download',
            '/api/download',
            '/update',
            '/api/update',
            '/files',
            '/api/files',
            '/assets',
            '/static/js/app.js',
            '/static/css/main.css',
        ]
        
        for endpoint in test_endpoints:
            url = urljoin(self.target_url, endpoint)
            
            try:
                resp = self.session.get(url, timeout=5)
                
                if resp.status_code == 200:
                    # Check response headers for integrity information
                    has_integrity = any(
                        header in resp.headers
                        for header in ['Digest', 'Content-MD5', 'X-Checksum']
                    )
                    
                    # Check for Subresource Integrity (SRI) in HTML
                    has_sri = 'integrity=' in resp.text if 'text/html' in resp.headers.get('Content-Type', '') else False
                    
                    if not has_integrity and resp.headers.get('Content-Type', '').startswith('application'):
                        vuln = {
                            "type": "Missing Integrity Check",
                            "severity": "MEDIUM",
                            "url": url,
                            "detail": "File served without integrity verification headers",
                            "recommendation": "Add Digest or Content-MD5 headers for integrity verification"
                        }
                        vulnerabilities.append(vuln)
                        if self.verbose:
                            self.log(f"No integrity check on {endpoint}", "WARNING")
                            
            except requests.exceptions.RequestException as e:
                if self.verbose:
                    self.log(f"Request failed for {endpoint}: {str(e)}", "ERROR")
        
        return vulnerabilities

    def test_unsigned_updates(self) -> List[Dict]:
        """Test for unsigned software updates"""
        self.log("Testing for unsigned updates", "INFO")
        vulnerabilities = []
        
        update_endpoints = [
            '/api/update',
            '/update',
            '/api/version',
            '/version',
            '/api/latest',
            '/latest',
            '/api/download/latest',
        ]
        
        for endpoint in update_endpoints:
            url = urljoin(self.target_url, endpoint)
            
            try:
                resp = self.session.get(url, timeout=5)
                
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                        
                        # Check for signature or hash
                        has_signature = any(
                            key in data
                            for key in ['signature', 'sig', 'hash', 'checksum', 'sha256', 'md5']
                        )
                        
                        if not has_signature:
                            vuln = {
                                "type": "Unsigned Update",
                                "severity": "HIGH",
                                "url": url,
                                "detail": "Update endpoint does not provide signatures or checksums",
                                "recommendation": "Sign all updates and provide verification mechanism"
                            }
                            vulnerabilities.append(vuln)
                            self.log(f"Unsigned update endpoint: {endpoint}", "WARNING")
                            
                    except json.JSONDecodeError:
                        pass
                        
            except requests.exceptions.RequestException as e:
                if self.verbose:
                    self.log(f"Request failed for {endpoint}: {str(e)}", "ERROR")
        
        return vulnerabilities

    def test_ci_cd_exposure(self) -> List[Dict]:
        """Test for exposed CI/CD configuration"""
        self.log("Testing for CI/CD configuration exposure", "INFO")
        vulnerabilities = []
        
        # Common CI/CD config files
        cicd_files = [
            '/.git/config',
            '/.git/HEAD',
            '/.github/workflows',
            '/.gitlab-ci.yml',
            '/.travis.yml',
            '/Jenkinsfile',
            '/.circleci/config.yml',
            '/azure-pipelines.yml',
            '/.drone.yml',
            '/bitbucket-pipelines.yml',
            '/.github/workflows/main.yml',
            '/.github/workflows/deploy.yml',
        ]
        
        for file_path in cicd_files:
            url = urljoin(self.target_url, file_path)
            
            try:
                resp = self.session.get(url, timeout=5)
                
                if resp.status_code == 200:
                    # Check if actual CI/CD content
                    cicd_indicators = [
                        'pipeline', 'build', 'deploy', 'workflow',
                        'job', 'stage', 'script', 'docker', 'kubernetes'
                    ]
                    
                    if any(indicator in resp.text.lower() for indicator in cicd_indicators):
                        vuln = {
                            "type": "Exposed CI/CD Configuration",
                            "severity": "HIGH",
                            "url": url,
                            "file": file_path,
                            "detail": "CI/CD configuration file publicly accessible",
                            "recommendation": "Remove CI/CD files from production or restrict access"
                        }
                        vulnerabilities.append(vuln)
                        self.log(f"Exposed CI/CD config: {file_path}", "WARNING")
                        
            except requests.exceptions.RequestException as e:
                if self.verbose:
                    self.log(f"Request failed for {file_path}: {str(e)}", "ERROR")
        
        return vulnerabilities

    def test_dependency_confusion(self) -> List[Dict]:
        """Test for dependency confusion vulnerabilities"""
        self.log("Testing for dependency confusion indicators", "INFO")
        vulnerabilities = []
        
        package_files = [
            '/package.json',
            '/composer.json',
            '/requirements.txt',
            '/pom.xml',
            '/build.gradle',
            '/Gemfile',
            '/go.mod',
        ]
        
        for file_path in package_files:
            url = urljoin(self.target_url, file_path)
            
            try:
                resp = self.session.get(url, timeout=5)
                
                if resp.status_code == 200:
                    vuln = {
                        "type": "Exposed Dependency File",
                        "severity": "MEDIUM",
                        "url": url,
                        "file": file_path,
                        "detail": "Package dependency file is publicly accessible",
                        "recommendation": "Remove dependency files from production deployment"
                    }
                    vulnerabilities.append(vuln)
                    self.log(f"Exposed dependency file: {file_path}", "WARNING")
                    
                    # Check for private package indicators
                    if 'package.json' in file_path:
                        try:
                            pkg_data = resp.json()
                            if 'dependencies' in pkg_data or 'devDependencies' in pkg_data:
                                deps = {**pkg_data.get('dependencies', {}), **pkg_data.get('devDependencies', {})}
                                
                                # Look for internal/private package names
                                private_indicators = ['@company', '@internal', 'file:', 'git+']
                                for dep_name in deps.keys():
                                    if any(indicator in dep_name for indicator in private_indicators):
                                        vuln = {
                                            "type": "Dependency Confusion Risk",
                                            "severity": "HIGH",
                                            "url": url,
                                            "detail": f"Private/internal package detected: {dep_name}",
                                            "recommendation": "Use scoped packages and configure private registries"
                                        }
                                        vulnerabilities.append(vuln)
                                        self.log(f"Dependency confusion risk: {dep_name}", "WARNING")
                                        break
                        except json.JSONDecodeError:
                            pass
                            
            except requests.exceptions.RequestException as e:
                if self.verbose:
                    self.log(f"Request failed for {file_path}: {str(e)}", "ERROR")
        
        return vulnerabilities

    def test_insecure_jwt(self) -> List[Dict]:
        """Test for insecure JWT implementation"""
        self.log("Testing JWT security", "INFO")
        vulnerabilities = []
        
        jwt_endpoints = [
            '/api/login',
            '/api/auth',
            '/login',
            '/auth',
            '/api/token',
            '/token',
        ]
        
        for endpoint in jwt_endpoints:
            url = urljoin(self.target_url, endpoint)
            
            try:
                resp = self.session.post(
                    url,
                    json={'username': 'test', 'password': 'test'},
                    timeout=5
                )
                
                # Check for JWT in response
                jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
                jwt_match = re.search(jwt_pattern, resp.text)
                
                if jwt_match:
                    jwt_token = jwt_match.group(0)
                    
                    # Try to decode JWT without verification
                    try:
                        parts = jwt_token.split('.')
                        if len(parts) == 3:
                            # Decode header
                            header = json.loads(base64.urlsafe_b64decode(parts[0] + '=='))
                            
                            # Check for weak algorithms
                            if header.get('alg') == 'none':
                                vuln = {
                                    "type": "Insecure JWT - None Algorithm",
                                    "severity": "CRITICAL",
                                    "url": url,
                                    "detail": "JWT uses 'none' algorithm (no signature)",
                                    "recommendation": "Enforce strong signature algorithms (RS256, ES256)"
                                }
                                vulnerabilities.append(vuln)
                                self.log(f"JWT with 'none' algorithm: {endpoint}", "WARNING")
                                
                            elif header.get('alg') in ['HS256', 'HS384', 'HS512']:
                                vuln = {
                                    "type": "Weak JWT Algorithm",
                                    "severity": "MEDIUM",
                                    "url": url,
                                    "algorithm": header.get('alg'),
                                    "detail": "JWT uses symmetric algorithm (vulnerable to key confusion)",
                                    "recommendation": "Use asymmetric algorithms (RS256, ES256)"
                                }
                                vulnerabilities.append(vuln)
                                if self.verbose:
                                    self.log(f"JWT with {header.get('alg')}: {endpoint}", "INFO")
                                    
                    except Exception as e:
                        if self.verbose:
                            self.log(f"Could not decode JWT: {str(e)}", "ERROR")
                            
            except requests.exceptions.RequestException as e:
                if self.verbose:
                    self.log(f"Request failed for {endpoint}: {str(e)}", "ERROR")
        
        return vulnerabilities

    def test_tampered_cookies(self) -> List[Dict]:
        """Test for unsigned or weakly signed cookies"""
        self.log("Testing cookie integrity", "INFO")
        vulnerabilities = []
        
        try:
            resp = self.session.get(self.target_url, timeout=5)
            
            if 'Set-Cookie' in resp.headers:
                cookies = resp.headers.get('Set-Cookie', '')
                
                # Check for signed cookies
                if not any(sig in cookies for sig in ['signature=', 'sig=', '.sig']):
                    vuln = {
                        "type": "Unsigned Cookies",
                        "severity": "MEDIUM",
                        "url": self.target_url,
                        "detail": "Session cookies are not cryptographically signed",
                        "recommendation": "Use signed cookies or JWT tokens"
                    }
                    vulnerabilities.append(vuln)
                    self.log("Unsigned cookies detected", "WARNING")
                    
        except requests.exceptions.RequestException as e:
            if self.verbose:
                self.log(f"Request failed: {str(e)}", "ERROR")
        
        return vulnerabilities

    def test_sri_headers(self) -> List[Dict]:
        """Test for Subresource Integrity (SRI)"""
        self.log("Testing Subresource Integrity (SRI)", "INFO")
        vulnerabilities = []
        
        try:
            resp = self.session.get(self.target_url, timeout=5)
            
            if 'text/html' in resp.headers.get('Content-Type', ''):
                # Find external scripts and stylesheets
                script_pattern = r'<script[^>]+src=["\']https?://[^"\']+["\'][^>]*>'
                link_pattern = r'<link[^>]+href=["\']https?://[^"\']+["\'][^>]*>'
                
                scripts = re.findall(script_pattern, resp.text)
                links = re.findall(link_pattern, resp.text)
                
                # Check for SRI
                missing_sri = []
                for script in scripts:
                    if 'integrity=' not in script:
                        missing_sri.append(script[:50] + '...')
                        
                for link in links:
                    if 'stylesheet' in link and 'integrity=' not in link:
                        missing_sri.append(link[:50] + '...')
                
                if missing_sri:
                    vuln = {
                        "type": "Missing Subresource Integrity",
                        "severity": "MEDIUM",
                        "url": self.target_url,
                        "count": len(missing_sri),
                        "detail": f"{len(missing_sri)} external resources without SRI",
                        "recommendation": "Add integrity attributes to external scripts and stylesheets"
                    }
                    vulnerabilities.append(vuln)
                    self.log(f"Missing SRI on {len(missing_sri)} resources", "WARNING")
                    
        except requests.exceptions.RequestException as e:
            if self.verbose:
                self.log(f"Request failed: {str(e)}", "ERROR")
        
        return vulnerabilities

    def generate_report(self, output_file: str = None):
        """Generate a detailed report of findings"""
        report = {
            "scan_time": datetime.now().isoformat(),
            "target": self.target_url,
            "total_vulnerabilities": len(self.results),
            "vulnerabilities": self.results,
            "summary": {
                "CRITICAL": len([v for v in self.results if v.get("severity") == "CRITICAL"]),
                "HIGH": len([v for v in self.results if v.get("severity") == "HIGH"]),
                "MEDIUM": len([v for v in self.results if v.get("severity") == "MEDIUM"]),
                "LOW": len([v for v in self.results if v.get("severity") == "LOW"])
            }
        }
        
        print(f"\n{Colors.HEADER}{'='*60}")
        print(f"SOFTWARE & DATA INTEGRITY FAILURES REPORT")
        print(f"{'='*60}{Colors.END}")
        print(f"Target: {self.target_url}")
        print(f"Total Vulnerabilities Found: {len(self.results)}")
        print(f"  CRITICAL: {report['summary']['CRITICAL']}")
        print(f"  HIGH: {report['summary']['HIGH']}")
        print(f"  MEDIUM: {report['summary']['MEDIUM']}")
        print(f"  LOW: {report['summary']['LOW']}")
        print(f"{'='*60}\n")
        
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(report, f, indent=2)
            self.log(f"Report saved to {output_file}", "SUCCESS")
        
        return report

    def run_full_scan(self):
        """Execute all integrity failure tests"""
        self.print_banner()
        self.log(f"Starting integrity scan on {self.target_url}", "INFO")
        
        # Run all tests
        self.results.extend(self.test_insecure_deserialization())
        self.results.extend(self.test_missing_integrity_checks())
        self.results.extend(self.test_unsigned_updates())
        self.results.extend(self.test_ci_cd_exposure())
        self.results.extend(self.test_dependency_confusion())
        self.results.extend(self.test_insecure_jwt())
        self.results.extend(self.test_tampered_cookies())
        self.results.extend(self.test_sri_headers())
        
        self.log("Scan completed", "SUCCESS")

def main():
    parser = argparse.ArgumentParser(
        description="OWASP A08: Software and Data Integrity Failures Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 a08_scanner.py -u https://example.com
  python3 a08_scanner.py -u https://example.com -o report.json
  python3 a08_scanner.py -u https://example.com -v
        """
    )
    
    parser.add_argument("-u", "--url", required=True, help="Target URL")
    parser.add_argument("-o", "--output", help="Output JSON report file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    scanner = IntegrityFailureScanner(args.url, args.verbose)
    scanner.run_full_scan()
    scanner.generate_report(args.output)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{Colors.WARNING}[!] Scan interrupted by user{Colors.END}")
        sys.exit(0)
    except Exception as e:
        print(f"{Colors.FAIL}[ERROR] {str(e)}{Colors.END}")
        sys.exit(1)
