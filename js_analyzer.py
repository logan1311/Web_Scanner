# src/js_analyzer.py
import requests
import re
import json
from urllib.parse import urljoin
from urllib3.util import parse_url

class JSAnalyzer:
    def __init__(self, base_url, session):
        self.base_url = base_url
        self.session = session
        self.found_secrets = []
        
        # Patterns to search for in JavaScript
        self.secret_patterns = {
            'api_keys': [
                r'api[_-]?key["\']?\\s*[:=]\\s*["\']([a-zA-Z0-9]{32,})["\']',
                r'apikey["\']?\\s*[:=]\\s*["\']([a-zA-Z0-9]{32,})["\']',
                r'secret["\']?\\s*[:=]\\s*["\']([a-zA-Z0-9]{32,})["\']',
            ],
            'tokens': [
                r'access[_-]?token["\']?\\s*[:=]\\s*["\']([a-zA-Z0-9_-]{32,})["\']',
                r'auth[_-]?token["\']?\\s*[:=]\\s*["\']([a-zA-Z0-9_-]{32,})["\']',
                r'bearer["\']?\\s*[:=]\\s*["\']([a-zA-Z0-9_-]{32,})["\']',
            ],
            'passwords': [
                r'password["\']?\\s*[:=]\\s*["\']([^"\']+)["\']',
                r'pwd["\']?\\s*[:=]\\s*["\']([^"\']+)["\']',
                r'pass["\']?\\s*[:=]\\s*["\']([^"\']+)["\']',
            ],
            'endpoints': [
                r'["\'](/(api|v[0-9])/[a-zA-Z0-9_/-]+)["\']',
                r'["\'](/(admin|user|auth)/[a-zA-Z0-9_/-]+)["\']',
                r'url["\']?\\s*[:=]\\s*["\']([^"\']+api[^"\']*)["\']',
            ],
            'debug_flags': [
                r'debug\\s*[:=]\\s*true',
                r'test[_-]?mode\\s*[:=]\\s*true',
                r'development\\s*[:=]\\s*true',
            ]
        }
    
    def analyze(self):
        """Main analysis method"""
        findings = []
        
        print("[JS] Analyzing JavaScript for secrets and endpoints...")
        
        # Get main page and extract JS files
        js_urls = self.extract_js_urls(self.base_url)
        
        # Analyze each JS file
        for js_url in js_urls:
            js_findings = self.analyze_js_file(js_url)
            findings.extend(js_findings)
        
        # Also analyze inline JavaScript
        inline_findings = self.analyze_inline_js(self.base_url)
        findings.extend(inline_findings)
        
        print(f"[JS] Found {len(findings)} interesting items in JavaScript")
        return findings
    
    def extract_js_urls(self, url):
        """Extract JavaScript file URLs from a page"""
        js_urls = []
        
        try:
            response = self.session.get(url)
            
            # Find script tags with src attribute
            script_pattern = r'<script[^>]*src=["\']([^"\']+\\.js[^"\']*)["\'][^>]*>'
            scripts = re.findall(script_pattern, response.text, re.IGNORECASE)
            
            for script in scripts:
                full_url = urljoin(url, script)
                js_urls.append(full_url)
            
            # Also look for dynamically loaded JS
            dynamic_patterns = [
                r'["\']([^"\']+\\.js)["\']',
                r'loadScript\\s*\\(\\s*["\']([^"\']+)["\']',
                r'require\\s*\\(\\s*["\']([^"\']+)["\']',
            ]
            
            for pattern in dynamic_patterns:
                matches = re.findall(pattern, response.text, re.IGNORECASE)
                for match in matches:
                    if '.js' in match:
                        full_url = urljoin(url, match)
                        js_urls.append(full_url)
                        
        except Exception as e:
            print(f"[-] Failed to extract JS from {url}: {e}")
        
        return list(set(js_urls))  # Remove duplicates
    
    def analyze_js_file(self, js_url):
        """Analyze a single JavaScript file"""
        findings = []
        
        try:
            response = self.session.get(js_url, timeout=10)
            js_content = response.text
            
            print(f"  Analyzing: {js_url}")
            
            # Search for secrets
            for secret_type, patterns in self.secret_patterns.items():
                for pattern in patterns:
                    matches = re.findall(pattern, js_content, re.IGNORECASE)
                    for match in matches:
                        if len(match) > 5:  # Basic length check
                            findings.append({
                                'type': f'JavaScript {secret_type.title()}',
                                'severity': 'High' if secret_type in ['api_keys', 'tokens'] else 'Medium',
                                'description': f'Found {secret_type} in JavaScript',
                                'evidence': f'File: {js_url} | Pattern: {secret_type} | Value: {match[:50]}...',
                                'file': js_url,
                                'secret_type': secret_type,
                                'value': match[:100]  # Only store first 100 chars
                            })
            
            # Look for interesting function names
            interesting_functions = [
                'admin', 'login', 'password', 'secret', 'key', 'token',
                'debug', 'test', 'development', 'backdoor', 'shell'
            ]
            
            function_pattern = r'function\\s+([a-zA-Z0-9_]+)'
            functions = re.findall(function_pattern, js_content)
            
            for func in functions:
                if any(keyword in func.lower() for keyword in interesting_functions):
                    findings.append({
                        'type': 'Interesting JavaScript Function',
                        'severity': 'Low',
                        'description': f'Suspicious function name: {func}',
                        'evidence': f'File: {js_url} | Function: {func}',
                        'file': js_url,
                        'function': func
                    })
            
            # Look for AJAX calls to internal endpoints
            ajax_patterns = [
                r'\\.(get|post|ajax)\\s*\\(\\s*["\']([^"\']+)["\']',
                r'fetch\\s*\\(\\s*["\']([^"\']+)["\']',
                r'axios\\.(get|post)\\s*\\(\\s*["\']([^"\']+)["\']',
            ]
            
            for pattern in ajax_patterns:
                matches = re.findall(pattern, js_content, re.IGNORECASE)
                for match in matches:
                    if isinstance(match, tuple):
                        endpoint = match[1]
                    else:
                        endpoint = match
                    
                    if not endpoint.startswith(('http://', 'https://')):
                        findings.append({
                            'type': 'JavaScript API Endpoint',
                            'severity': 'Informational',
                            'description': f'AJAX call to: {endpoint}',
                            'evidence': f'File: {js_url} | Endpoint: {endpoint}',
                            'file': js_url,
                            'endpoint': endpoint
                        })
                        
        except Exception as e:
            print(f"[-] Failed to analyze {js_url}: {e}")
        
        return findings
    
    def analyze_inline_js(self, url):
        """Analyze inline JavaScript in HTML pages"""
        findings = []
        
        try:
            response = self.session.get(url)
            
            # Extract inline JavaScript between script tags
            inline_pattern = r'<script[^>]*>(.*?)</script>'
            inline_scripts = re.findall(inline_pattern, response.text, re.DOTALL | re.IGNORECASE)
            
            for i, script in enumerate(inline_scripts):
                if len(script.strip()) > 50:  # Only analyze substantial scripts
                    for secret_type, patterns in self.secret_patterns.items():
                        for pattern in patterns:
                            matches = re.findall(pattern, script, re.IGNORECASE)
                            for match in matches:
                                if len(match) > 5:
                                    findings.append({
                                        'type': f'Inline JS {secret_type.title()}',
                                        'severity': 'High' if secret_type in ['api_keys', 'tokens'] else 'Medium',
                                        'description': f'Found {secret_type} in inline JavaScript',
                                        'evidence': f'Page: {url} | Pattern: {secret_type} | Value: {match[:50]}...',
                                        'page': url,
                                        'secret_type': secret_type,
                                        'value': match[:100]
                                    })
                                    
        except Exception as e:
            print(f"[-] Failed to analyze inline JS: {e}")
        
        return findings

if __name__ == "__main__":
    import requests
    analyzer = JSAnalyzer("http://testphp.vulnweb.com", requests.Session())
    results = analyzer.analyze()
    for finding in results:
        print(f"{finding['severity']}: {finding['description']}")