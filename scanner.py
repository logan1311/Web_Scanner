# src/scanner.py
import requests
import argparse
import sys
import os
import time
import json
from urllib.parse import urljoin
from datetime import datetime

# Add current directory to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    from sql_injection import SQLiTester
    from xss_scanner import XSSTester
    from directory_brute import DirectoryBrute
    from command_injection import CommandInjectionTester
    from auth_scanner import AuthScanner
    from file_upload import FileUploadTester
    from ssrf_scanner import SSRFScanner
    from js_analyzer import JSAnalyzer
    from api_scanner import APIScanner
    from auto_exploit import AutoExploiter
    from oscp_timer import OSCPTimer
    from evidence import EvidenceCollector
except ImportError as e:
    print(f"❌ Import error: {e}")
    print("💡 Some advanced features may not be available")

class EnhancedOSCPScanner:
    def __init__(self, target_url, username=None, password=None, lhost=None, lport=4444):
        self.target_url = target_url.rstrip('/')
        self.session = requests.Session()
        self.lhost = lhost
        self.lport = lport
        
        # Enhanced configuration
        self.config = {
            'rate_limit': 0.5,  # seconds between requests
            'timeout': 10,
            'user_agents': [
                'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
                'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
            ]
        }
        
        # Randomize user agent
        import random
        self.session.headers.update({
            'User-Agent': random.choice(self.config['user_agents']),
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        })
        
        self.results = {
            'target': target_url,
            'vulnerabilities': [],
            'findings': [],
            'exploits': [],
            'evidence': [],
            'scan_time': None
        }
        
        # Initialize modules
        self.auth_scanner = AuthScanner(target_url, self.session, username, password) if username else None
        self.evidence_collector = EvidenceCollector()
        self.auto_exploiter = AutoExploiter(target_url, self.session, lhost, lport) if lhost else None
        
        # Create directories
        os.makedirs("reports", exist_ok=True)
        os.makedirs("evidence", exist_ok=True)
        os.makedirs("wordlists", exist_ok=True)
    
    def rate_limit(self):
        """Respect rate limiting"""
        time.sleep(self.config['rate_limit'])
    
    def check_connection(self):
        """Enhanced connection check"""
        try:
            response = self.session.get(self.target_url, timeout=self.config['timeout'])
            self.rate_limit()
            return response.status_code == 200
        except Exception as e:
            print(f"[-] Connection failed: {e}")
            return False
    
    def comprehensive_scan(self):
        """Run all scanning modules"""
        start_time = time.time()
        
        print(f"[*] Starting Enhanced OSCP Scan for: {self.target_url}")
        print("[*] This is a comprehensive scan and may take 10-30 minutes...")
        
        if not self.check_connection():
            return False
        
        # Phase 1: Reconnaissance
        print("\n[PHASE 1] RECONNAISSANCE")
        print("=" * 40)
        self.scan_headers()
        self.scan_robots_txt()
        
        # JavaScript Analysis
        print("[+] Analyzing JavaScript for secrets...")
        try:
            js_analyzer = JSAnalyzer(self.target_url, self.session)
            js_findings = js_analyzer.analyze()
            self.results['findings'].extend(js_findings)
        except Exception as e:
            print(f"[-] JS analysis failed: {e}")
        
        # API Endpoint Discovery
        print("[+] Discovering API endpoints...")
        try:
            api_scanner = APIScanner(self.target_url, self.session)
            api_findings = api_scanner.discover_endpoints()
            self.results['findings'].extend(api_findings)
        except Exception as e:
            print(f"[-] API discovery failed: {e}")
        
        # Phase 2: Unauthenticated Scanning
        print("\n[PHASE 2] UNAUTHENTICATED SCANNING")
        print("=" * 40)
        
        scanners = [
            ('SQL Injection', SQLiTester),
            ('XSS', XSSTester),
            ('Directory Enumeration', DirectoryBrute),
            ('Command Injection', CommandInjectionTester),
            ('SSRF', SSRFScanner),
            ('File Upload', FileUploadTester)
        ]
        
        for name, scanner_class in scanners:
            print(f"[+] Testing for {name}...")
            try:
                scanner = scanner_class(self.target_url, self.session)
                if hasattr(scanner, 'test_all'):
                    results = scanner.test_all()
                    self.results['vulnerabilities'].extend(results)
                self.rate_limit()
            except Exception as e:
                print(f"[-] {name} scan failed: {e}")
        
        # Phase 3: Authenticated Scanning (if credentials provided)
        if self.auth_scanner and self.auth_scanner.authenticate():
            print("\n[PHASE 3] AUTHENTICATED SCANNING")
            print("=" * 40)
            
            auth_scanners = [
                ('Authenticated SQLi', SQLiTester),
                ('Authenticated XSS', XSSTester),
                ('Authenticated File Upload', FileUploadTester)
            ]
            
            for name, scanner_class in auth_scanners:
                print(f"[+] Testing for {name}...")
                try:
                    scanner = scanner_class(self.target_url, self.auth_scanner.session)
                    if hasattr(scanner, 'test_all'):
                        results = scanner.test_all()
                        self.results['vulnerabilities'].extend(results)
                    self.rate_limit()
                except Exception as e:
                    print(f"[-] {name} scan failed: {e}")
        
        # Phase 4: Auto-Exploitation
        if self.auto_exploiter:
            print("\n[PHASE 4] AUTO-EXPLOITATION")
            print("=" * 40)
            
            exploits = self.auto_exploiter.exploit_vulnerabilities(self.results['vulnerabilities'])
            self.results['exploits'].extend(exploits)
        
        # Phase 5: Evidence Collection
        print("\n[PHASE 5] EVIDENCE COLLECTION")
        print("=" * 40)
        
        for vuln in self.results['vulnerabilities']:
            if vuln['severity'] in ['Critical', 'High']:
                evidence = self.evidence_collector.collect(vuln)
                self.results['evidence'].append(evidence)
        
        # Calculate scan time
        scan_time = time.time() - start_time
        self.results['scan_time'] = f"{scan_time:.2f} seconds"
        
        print(f"\n[+] Comprehensive scan completed in {scan_time:.2f} seconds")
        return True
    
    def scan_headers(self):
        """Enhanced header scanning"""
        print("[+] Scanning HTTP headers...")
        try:
            response = self.session.get(self.target_url)
            headers = response.headers
            
            security_headers = {
                'X-Frame-Options': 'Clickjacking protection',
                'X-Content-Type-Options': 'MIME sniffing protection', 
                'X-XSS-Protection': 'XSS protection',
                'Content-Security-Policy': 'Content Security Policy',
                'Strict-Transport-Security': 'HSTS enforcement'
            }
            
            for header, description in security_headers.items():
                if header not in headers:
                    self.results['findings'].append({
                        'type': 'Missing Security Header',
                        'severity': 'Medium',
                        'description': f'Missing {header} - {description}',
                        'evidence': f'Header {header} not present'
                    })
            
            # Enhanced information disclosure checks
            sensitive_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version']
            for header in sensitive_headers:
                if header in headers:
                    self.results['findings'].append({
                        'type': 'Information Disclosure',
                        'severity': 'Low',
                        'description': f'{header} disclosed: {headers[header]}',
                        'evidence': f'{header}: {headers[header]}'
                    })
                    
        except Exception as e:
            print(f"[-] Header scan failed: {e}")
    
    def scan_robots_txt(self):
        """Enhanced robots.txt analysis"""
        print("[+] Checking robots.txt and other common files...")
        
        common_files = ['/robots.txt', '/sitemap.xml', '/crossdomain.xml', '/clientaccesspolicy.xml']
        
        for file_path in common_files:
            try:
                file_url = urljoin(self.target_url, file_path)
                response = self.session.get(file_url, timeout=5)
                
                if response.status_code == 200:
                    self.results['findings'].append({
                        'type': f'Accessible File',
                        'severity': 'Informational',
                        'description': f'Found accessible file: {file_path}',
                        'evidence': f'URL: {file_url} (Status: 200)'
                    })
                    
                    # Analyze robots.txt content
                    if 'robots.txt' in file_path:
                        content = response.text.lower()
                        interesting_keywords = ['admin', 'login', 'config', 'backup', 'database', 'upload']
                        found_keywords = [kw for kw in interesting_keywords if kw in content]
                        
                        if found_keywords:
                            self.results['findings'].append({
                                'type': 'Sensitive Paths in robots.txt',
                                'severity': 'Low',
                                'description': f'robots.txt contains interesting keywords: {", ".join(found_keywords)}',
                                'evidence': f'Keywords found: {", ".join(found_keywords)}'
                            })
                            
            except Exception as e:
                continue
    
    def show_detailed_summary(self):
        """Enhanced results summary"""
        print("\n" + "="*60)
        print("COMPREHENSIVE SCAN SUMMARY")
        print("="*60)
        
        vulns = self.results['vulnerabilities']
        findings = self.results['findings']
        exploits = self.results['exploits']
        
        # Count by severity
        critical = len([v for v in vulns if v['severity'] == 'Critical'])
        high = len([v for v in vulns if v['severity'] == 'High'])
        medium = len([v for v in vulns if v['severity'] == 'Medium'])
        low = len([v for v in vulns if v['severity'] == 'Low'])
        
        print(f"Critical Vulnerabilities: {critical}")
        print(f"High Vulnerabilities: {high}") 
        print(f"Medium Vulnerabilities: {medium}")
        print(f"Low Vulnerabilities: {low}")
        print(f"Informational Findings: {len(findings)}")
        print(f"Successful Exploits: {len(exploits)}")
        print(f"Total Findings: {len(vulns) + len(findings)}")
        
        # Show critical findings
        if critical > 0 or high > 0:
            print("\n[!] CRITICAL & HIGH SEVERITY FINDINGS:")
            for vuln in vulns:
                if vuln['severity'] in ['Critical', 'High']:
                    print(f"  - {vuln['type']}: {vuln['description']}")
                    if 'url' in vuln:
                        print(f"    URL: {vuln['url']}")
        
        # Show successful exploits
        if exploits:
            print("\n[!] SUCCESSFUL EXPLOITS:")
            for exploit in exploits:
                print(f"  - {exploit['type']}: {exploit['description']}")
                if 'shell_url' in exploit:
                    print(f"    Shell: {exploit['shell_url']}")

def main():
    parser = argparse.ArgumentParser(description='Enhanced OSCP Web Vulnerability Scanner')
    parser.add_argument('target', help='Target URL (e.g., http://example.com)')
    parser.add_argument('-u', '--username', help='Username for authentication')
    parser.add_argument('-p', '--password', help='Password for authentication')
    parser.add_argument('--lhost', help='Your IP for reverse shells')
    parser.add_argument('--lport', type=int, default=4444, help='Listener port for reverse shells')
    parser.add_argument('-o', '--output', help='Output report file')
    
    args = parser.parse_args()
    
    # Initialize enhanced scanner
    scanner = EnhancedOSCPScanner(
        args.target, 
        username=args.username,
        password=args.password,
        lhost=args.lhost,
        lport=args.lport
    )
    
    # Run comprehensive scan
    success = scanner.comprehensive_scan()
    
    if success:
        scanner.show_detailed_summary()
        
        # Generate report
        if args.output:
            try:
                from oscp_report import OSCPReportGenerator
                report_generator = OSCPReportGenerator()
                report = report_generator.generate(scanner.results)
                
                with open(args.output, 'w', encoding='utf-8') as f:
                    f.write(report)
                print(f"\n[+] Comprehensive report saved to: {args.output}")
            except Exception as e:
                print(f"[-] Report generation failed: {e}")

if __name__ == "__main__":
    main()