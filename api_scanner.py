# src/api_scanner.py
import requests
import re
import json
from urllib.parse import urljoin

class APIScanner:
    def __init__(self, base_url, session):
        self.base_url = base_url
        self.session = session
        
        # Common API endpoints and patterns
        self.api_patterns = [
            '/api/v1/', '/api/v2/', '/api/v3/', '/v1/api/', '/v2/api/',
            '/rest/', '/graphql', '/jsonrpc', '/xmlrpc', '/soap',
            '/oauth/', '/auth/', '/token', '/user/', '/admin/',
            '/users/', '/products/', '/orders/', '/data/',
            '/swagger.json', '/swagger.yaml', '/openapi.json',
            '/api-docs', '/api/docs', '/documentation'
        ]
        
        self.common_endpoints = [
            '/api/users', '/api/admin', '/api/auth', '/api/login',
            '/api/register', '/api/profile', '/api/config',
            '/api/settings', '/api/files', '/api/upload'
        ]
    
    def discover_endpoints(self):
        """Discover API endpoints"""
        findings = []
        
        print("[API] Discovering API endpoints...")
        
        # Test common API patterns
        for pattern in self.api_patterns:
            test_url = urljoin(self.base_url, pattern)
            try:
                response = self.session.get(test_url, timeout=5)
                if response.status_code in [200, 201, 401, 403]:
                    findings.append({
                        'type': 'API Endpoint Discovered',
                        'severity': 'Informational',
                        'description': f'API endpoint found: {pattern}',
                        'evidence': f'URL: {test_url} | Status: {response.status_code}',
                        'endpoint': pattern,
                        'url': test_url,
                        'status': response.status_code
                    })
                    print(f"[+] API endpoint: {pattern} ({response.status_code})")
            except:
                continue
        
        # Test common REST endpoints
        for endpoint in self.common_endpoints:
            test_url = urljoin(self.base_url, endpoint)
            try:
                response = self.session.get(test_url, timeout=5)
                if response.status_code != 404:
                    findings.append({
                        'type': 'REST Endpoint Discovered',
                        'severity': 'Informational',
                        'description': f'REST endpoint found: {endpoint}',
                        'evidence': f'URL: {test_url} | Status: {response.status_code}',
                        'endpoint': endpoint,
                        'url': test_url,
                        'status': response.status_code
                    })
            except:
                continue
        
        # Look for API documentation
        doc_findings = self.find_api_documentation()
        findings.extend(doc_findings)
        
        # Extract API endpoints from JavaScript
        js_findings = self.extract_apis_from_js()
        findings.extend(js_findings)
        
        print(f"[API] Found {len(findings)} API-related endpoints")
        return findings
    
    def find_api_documentation(self):
        """Find API documentation endpoints"""
        findings = []
        
        doc_endpoints = [
            '/swagger', '/swagger-ui', '/swagger/index.html',
            '/api-docs', '/api/docs', '/documentation',
            '/redoc', '/docs', '/help', '/explorer'
        ]
        
        for endpoint in doc_endpoints:
            test_url = urljoin(self.base_url, endpoint)
            try:
                response = self.session.get(test_url, timeout=5)
                if response.status_code == 200:
                    # Check if it looks like API docs
                    if any(keyword in response.text.lower() for keyword in ['swagger', 'openapi', 'api', 'endpoint']):
                        findings.append({
                            'type': 'API Documentation',
                            'severity': 'Low',
                            'description': f'API documentation found: {endpoint}',
                            'evidence': f'URL: {test_url}',
                            'documentation_url': test_url
                        })
                        print(f"[+] API documentation: {endpoint}")
            except:
                continue
        
        return findings
    
    def extract_apis_from_js(self):
        """Extract API endpoints from JavaScript files"""
        findings = []
        
        try:
            # Get main page
            response = self.session.get(self.base_url)
            
            # Look for common API patterns in JavaScript
            api_patterns = [
                r'["\'](/api/v[0-9]/[a-zA-Z0-9_/-]+)["\']',
                r'["\'](/rest/[a-zA-Z0-9_/-]+)["\']',
                r'["\'](/graphql)["\']',
                r'["\'](/(users|auth|admin)/[a-zA-Z0-9_/-]+)["\']',
                r'fetch\\s*\\(\\s*["\']([^"\']+api[^"\']*)["\']',
                r'\\.(get|post)\\s*\\(\\s*["\']([^"\']+api[^"\']*)["\']',
            ]
            
            for pattern in api_patterns:
                matches = re.findall(pattern, response.text, re.IGNORECASE)
                for match in matches:
                    if isinstance(match, tuple):
                        endpoint = match[1] if match[1] else match[0]
                    else:
                        endpoint = match
                    
                    if endpoint and not endpoint.startswith(('http://', 'https://')):
                        full_url = urljoin(self.base_url, endpoint)
                        findings.append({
                            'type': 'JavaScript API Reference',
                            'severity': 'Informational',
                            'description': f'API endpoint referenced in JS: {endpoint}',
                            'evidence': f'Found in page source: {endpoint}',
                            'endpoint': endpoint,
                            'url': full_url
                        })
                        
        except Exception as e:
            print(f"[-] Failed to extract APIs from JS: {e}")
        
        return findings
    
    def test_api_security(self, endpoints):
        """Test discovered API endpoints for security issues"""
        security_findings = []
        
        print("[API] Testing API security...")
        
        for endpoint in endpoints:
            if 'url' in endpoint:
                url = endpoint['url']
                
                # Test for missing authentication
                try:
                    response = self.session.get(url, timeout=10)
                    if response.status_code == 200:
                        # Check if sensitive data is exposed
                        sensitive_patterns = [
                            r'password', r'email', r'token', r'key',
                            r'secret', r'credit', r'ssn', r'phone'
                        ]
                        
                        if any(pattern in response.text.lower() for pattern in sensitive_patterns):
                            security_findings.append({
                                'type': 'API Information Disclosure',
                                'severity': 'High',
                                'description': f'Sensitive data in API response: {url}',
                                'evidence': f'URL: {url} | Contains sensitive data',
                                'url': url
                            })
                            
                except Exception as e:
                    continue
                
                # Test for insecure HTTP methods
                try:
                    options_response = self.session.options(url, timeout=5)
                    if 'OPTIONS' in options_response.headers.get('Allow', ''):
                        # Check for dangerous methods
                        allowed_methods = options_response.headers.get('Allow', '')
                        dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
                        
                        for method in dangerous_methods:
                            if method in allowed_methods:
                                security_findings.append({
                                    'type': 'Insecure HTTP Methods',
                                    'severity': 'Medium',
                                    'description': f'Dangerous HTTP method allowed: {method}',
                                    'evidence': f'URL: {url} | Allowed: {allowed_methods}',
                                    'url': url,
                                    'methods': allowed_methods
                                })
                                break
                                
                except Exception as e:
                    continue
        
        return security_findings

if __name__ == "__main__":
    import requests
    scanner = APIScanner("http://testphp.vulnweb.com", requests.Session())
    results = scanner.discover_endpoints()
    for finding in results:
        print(f"{finding['severity']}: {finding['description']}")