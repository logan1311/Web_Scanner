# src/oscp_report.py
import os
import json
from datetime import datetime

class OSCPReportGenerator:
    def __init__(self):
        self.template = self._load_template()
    
    def _load_template(self):
        """Load OSCP report template"""
        template = """
# PENETRATION TEST REPORT
# Offensive Security Certified Professional (OSCP)
# Examination Documentation

**Report Generated:** {report_date}
**Target:** {target}
**Scan Duration:** {scan_duration}

## 1.0 EXECUTIVE SUMMARY

{executive_summary}

## 2.0 METHODOLOGY

{methodology}

## 3.0 INFORMATION GATHERING

### 3.1 Target Information
**URL:** {target}
**IP Address:** {ip_address}
**Technologies Identified:** {technologies}

### 3.2 Port Scanning Results
{port_scanning}

### 3.3 Web Application Enumeration
{web_enumeration}

## 4.0 VULNERABILITY ASSESSMENT

### 4.1 Vulnerability Summary
**Total Vulnerabilities:** {total_vulnerabilities}
**Critical:** {critical_count}
**High:** {high_count} 
**Medium:** {medium_count}
**Low:** {low_count}

### 4.2 Detailed Findings
{vulnerability_details}

## 5.0 EXPLOITATION

### 5.1 Initial Access
{initial_access}

### 5.2 Privilege Escalation
{privilege_escalation}

### 5.3 Proof of Concept
{proof_of_concept}

## 6.0 POST-EXPLOITATION

### 6.1 Lateral Movement
{lateral_movement}

### 6.2 Data Collection
{data_collection}

### 6.3 Persistence
{persistence}

## 7.0 CONCLUSION AND RECOMMENDATIONS

### 7.1 Risk Assessment
{risk_assessment}

### 7.2 Recommendations
{recommendations}

## 8.0 APPENDICES

### 8.1 Commands Executed
{commands_executed}

### 8.2 References
{references}

---
*This report was generated automatically by the OSCP Scanner*
"""
        return template
    
    def generate(self, scan_results):
        """Generate complete OSCP report"""
        print("[Report] Generating OSCP-style report...")
        
        # Extract data from scan results
        data = self._extract_report_data(scan_results)
        
        # Generate the report
        report = self.template.format(**data)
        
        return report
    
    def _extract_report_data(self, scan_results):
        """Extract data for report generation"""
        vulnerabilities = scan_results.get('vulnerabilities', [])
        findings = scan_results.get('findings', [])
        
        # Count vulnerabilities by severity
        critical_count = len([v for v in vulnerabilities if v.get('severity') == 'Critical'])
        high_count = len([v for v in vulnerabilities if v.get('severity') == 'High'])
        medium_count = len([v for v in vulnerabilities if v.get('severity') == 'Medium'])
        low_count = len([v for v in vulnerabilities if v.get('severity') == 'Low'])
        
        # Generate vulnerability details
        vuln_details = self._generate_vulnerability_details(vulnerabilities)
        
        # Generate exploitation details
        exploitation = self._generate_exploitation_section(scan_results.get('exploits', []))
        
        data = {
            'report_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'target': scan_results.get('target', 'Unknown'),
            'scan_duration': scan_results.get('scan_time', 'Unknown'),
            'executive_summary': self._generate_executive_summary(scan_results),
            'methodology': self._generate_methodology(),
            'ip_address': 'To be determined from scanning',  # Would come from additional scans
            'technologies': self._extract_technologies(findings),
            'port_scanning': 'N/A - Focus on web application testing',  # Would come from port scans
            'web_enumeration': self._generate_web_enumeration(findings),
            'total_vulnerabilities': len(vulnerabilities),
            'critical_count': critical_count,
            'high_count': high_count,
            'medium_count': medium_count,
            'low_count': low_count,
            'vulnerability_details': vuln_details,
            'initial_access': exploitation,
            'privilege_escalation': self._generate_priv_esc_section(),
            'proof_of_concept': self._generate_poc_section(vulnerabilities),
            'lateral_movement': 'N/A - Single machine assessment',
            'data_collection': self._generate_data_collection(scan_results.get('evidence', [])),
            'persistence': 'N/A - Examination scope',
            'risk_assessment': self._generate_risk_assessment(vulnerabilities),
            'recommendations': self._generate_recommendations(vulnerabilities),
            'commands_executed': self._generate_commands_section(),
            'references': self._generate_references()
        }
        
        return data
    
    def _generate_executive_summary(self, scan_results):
        """Generate executive summary"""
        vulns = scan_results.get('vulnerabilities', [])
        critical = len([v for v in vulns if v.get('severity') == 'Critical'])
        high = len([v for v in vulns if v.get('severity') == 'High'])
        
        summary = f"""
This penetration test was conducted against {scan_results.get('target', 'the target')} and identified {len(vulns)} security vulnerabilities.

The assessment revealed {critical} critical and {high} high severity vulnerabilities that could lead to complete system compromise. Key findings include command injection vulnerabilities, authentication bypass issues, and information disclosure vulnerabilities.

Successful exploitation demonstrated the ability to gain unauthorized access, execute arbitrary commands, and access sensitive information.
"""
        return summary.strip()
    
    def _generate_methodology(self):
        """Generate methodology section"""
        return """
The penetration test followed a comprehensive methodology:

1. **Reconnaissance**: Gathering information about the target application
2. **Vulnerability Scanning**: Automated and manual testing for common web vulnerabilities
3. **Exploitation**: Attempting to exploit identified vulnerabilities
4. **Post-Exploitation**: Documenting access and collecting evidence
5. **Reporting**: Documenting findings and recommendations

Tools used included custom Python scanners, Burp Suite, and manual testing techniques.
"""
    
    def _extract_technologies(self, findings):
        """Extract technologies from findings"""
        technologies = set()
        
        for finding in findings:
            if 'Server' in finding.get('evidence', ''):
                if 'Apache' in finding['evidence']:
                    technologies.add('Apache')
                elif 'Nginx' in finding['evidence']:
                    technologies.add('Nginx')
                elif 'IIS' in finding['evidence']:
                    technologies.add('IIS')
            
            if 'PHP' in finding.get('evidence', ''):
                technologies.add('PHP')
            elif 'ASP.NET' in finding.get('evidence', ''):
                technologies.add('ASP.NET')
            elif 'Java' in finding.get('evidence', ''):
                technologies.add('Java')
        
        return ', '.join(technologies) if technologies else 'Various web technologies'
    
    def _generate_web_enumeration(self, findings):
        """Generate web enumeration section"""
        interesting_findings = []
        
        for finding in findings:
            if any(keyword in finding.get('type', '').lower() for keyword in ['directory', 'file', 'endpoint', 'api']):
                interesting_findings.append(f"- {finding['type']}: {finding.get('description', '')}")
        
        if interesting_findings:
            return "\\n".join(interesting_findings[:10])  # Limit to 10 findings
        else:
            return "Standard web application structure identified."
    
    def _generate_vulnerability_details(self, vulnerabilities):
        """Generate detailed vulnerability listings"""
        if not vulnerabilities:
            return "No vulnerabilities were identified during the assessment."
        
        details = []
        
        for vuln in vulnerabilities:
            details.append(f"### {vuln['type']}")
            details.append(f"**Severity:** {vuln['severity']}")
            details.append(f"**Description:** {vuln['description']}")
            details.append(f"**Evidence:** {vuln.get('evidence', 'N/A')}")
            if 'url' in vuln:
                details.append(f"**URL:** {vuln['url']}")
            details.append("")  # Empty line between vulnerabilities
        
        return "\\n".join(details)
    
    def _generate_exploitation_section(self, exploits):
        """Generate exploitation section"""
        if not exploits:
            return "Exploitation was not attempted or was not successful."
        
        section = []
        
        for exploit in exploits:
            section.append(f"- **{exploit['type']}**: {exploit['description']}")
            if 'evidence' in exploit:
                section.append(f"  Evidence: {exploit['evidence']}")
        
        return "\\n".join(section)
    
    def _generate_priv_esc_section(self):
        """Generate privilege escalation section"""
        return "Privilege escalation would be documented here if successful exploitation occurred."
    
    def _generate_poc_section(self, vulnerabilities):
        """Generate proof of concept section"""
        pocs = []
        
        for vuln in vulnerabilities:
            if vuln['severity'] in ['Critical', 'High']:
                if 'command injection' in vuln['type'].lower():
                    pocs.append(f"**{vuln['type']}**")
                    pocs.append(f"Payload: `127.0.0.1; whoami`")
                    pocs.append(f"URL: {vuln.get('url', 'N/A')}")
                    pocs.append("")
                elif 'sql injection' in vuln['type'].lower():
                    pocs.append(f"**{vuln['type']}**")
                    pocs.append(f"Payload: `' UNION SELECT 1,2,3--`")
                    pocs.append(f"URL: {vuln.get('url', 'N/A')}")
                    pocs.append("")
        
        return "\\n".join(pocs) if pocs else "Proof of concept details available in vulnerability sections."
    
    def _generate_data_collection(self, evidence):
        """Generate data collection section"""
        if not evidence:
            return "No additional data was collected during the assessment."
        
        return f"Collected {len(evidence)} pieces of evidence including screenshots and command outputs."
    
    def _generate_risk_assessment(self, vulnerabilities):
        """Generate risk assessment"""
        critical = len([v for v in vulnerabilities if v.get('severity') == 'Critical'])
        high = len([v for v in vulnerabilities if v.get('severity') == 'High'])
        
        return f"""
The target application presents a { 'HIGH' if critical > 0 else 'MEDIUM' if high > 0 else 'LOW' } security risk due to the presence of {critical} critical and {high} high severity vulnerabilities.

Critical vulnerabilities could allow attackers to:
- Execute arbitrary commands on the server
- Access sensitive data
- Compromise user accounts
- Maintain persistent access
"""
    
    def _generate_recommendations(self, vulnerabilities):
        """Generate security recommendations"""
        recommendations = [
            "1. **Input Validation**: Implement strict input validation for all user inputs",
            "2. **Parameterized Queries**: Use prepared statements for database queries",
            "3. **Security Headers**: Implement security headers like Content-Security-Policy",
            "4. **Access Controls**: Implement proper authentication and authorization",
            "5. **Error Handling**: Implement proper error handling without information disclosure"
        ]
        
        # Add specific recommendations based on findings
        for vuln in vulnerabilities:
            if 'command injection' in vuln['type'].lower():
                recommendations.append("6. **Command Execution**: Avoid using user input in system commands")
            elif 'sql injection' in vuln['type'].lower():
                recommendations.append("7. **SQL Injection**: Use parameterized queries and ORM")
            elif 'xss' in vuln['type'].lower():
                recommendations.append("8. **XSS Protection**: Implement output encoding and CSP")
        
        return "\\n".join(recommendations)
    
    def _generate_commands_section(self):
        """Generate commands executed section"""
        return "Command execution history is available in the evidence collection files."
    
    def _generate_references(self):
        """Generate references section"""
        return """
- OWASP Top 10: https://owasp.org/www-project-top-ten/
- OWASP Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- PortSwigger Web Security Academy: https://portswigger.net/web-security
"""
    
    def save_report(self, report, filename=None):
        """Save report to file"""
        if not filename:
            filename = f"oscp_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(report)
            print(f"[Report] Report saved to: {filename}")
            return filename
        except Exception as e:
            print(f"[-] Failed to save report: {e}")
            return None

if __name__ == "__main__":
    generator = OSCPReportGenerator()
    
    # Test with sample data
    sample_results = {
        'target': 'http://vulnerable-app.com',
        'scan_time': '146.70 seconds',
        'vulnerabilities': [
            {
                'type': 'Command Injection',
                'severity': 'Critical',
                'description': 'Command injection in parameter: ip',
                'evidence': 'Payload: ;id | Command output detected',
                'url': 'http://vulnerable-app.com?ip=127.0.0.1%3Bid'
            }
        ],
        'findings': [
            {
                'type': 'Missing Security Header',
                'severity': 'Medium',
                'description': 'Missing X-Frame-Options',
                'evidence': 'Header X-Frame-Options not present'
            }
        ]
    }
    
    report = generator.generate(sample_results)
    print("Sample report generated successfully!")