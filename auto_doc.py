# src/auto_doc.py
import os
import json
from datetime import datetime

class AutoDocumentation:
    def __init__(self):
        self.docs_dir = "evidence"
        os.makedirs(self.docs_dir, exist_ok=True)
        
        self.commands_log = []
        self.screenshots_log = []
        self.findings_log = []
    
    def record_command(self, command, output, machine="unknown", timestamp=None):
        """Record a command and its output"""
        if not timestamp:
            timestamp = datetime.now().isoformat()
        
        entry = {
            'timestamp': timestamp,
            'machine': machine,
            'command': command,
            'output': output[:1000] + '...' if len(output) > 1000 else output  # Limit output size
        }
        
        self.commands_log.append(entry)
        
        # Save to file
        self._save_commands_log()
        
        print(f"[Docs] Command recorded: {command[:50]}...")
    
    def record_screenshot(self, url, filepath, description=""):
        """Record a screenshot"""
        entry = {
            'timestamp': datetime.now().isoformat(),
            'url': url,
            'filepath': filepath,
            'description': description
        }
        
        self.screenshots_log.append(entry)
        print(f"[Docs] Screenshot recorded: {filepath}")
    
    def record_finding(self, finding, machine="unknown"):
        """Record a vulnerability finding"""
        entry = {
            'timestamp': datetime.now().isoformat(),
            'machine': machine,
            'finding': finding
        }
        
        self.findings_log.append(entry)
        
        # Save to file
        self._save_findings_log()
        
        print(f"[Docs] Finding recorded: {finding['type']}")
    
    def _save_commands_log(self):
        """Save commands log to file"""
        try:
            filepath = os.path.join(self.docs_dir, "commands_log.json")
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(self.commands_log, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"[-] Failed to save commands log: {e}")
    
    def _save_findings_log(self):
        """Save findings log to file"""
        try:
            filepath = os.path.join(self.docs_dir, "findings_log.json")
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(self.findings_log, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"[-] Failed to save findings log: {e}")
    
    def generate_machine_report(self, machine_name, ip_address, findings, commands):
        """Generate a report for a specific machine"""
        report = {
            'machine_name': machine_name,
            'ip_address': ip_address,
            'report_generated': datetime.now().isoformat(),
            'findings': findings,
            'commands': commands,
            'total_findings': len(findings),
            'critical_findings': len([f for f in findings if f.get('severity') == 'Critical']),
            'exploitation_summary': self._generate_exploitation_summary(findings, commands)
        }
        
        # Save machine report
        filename = f"machine_report_{machine_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = os.path.join(self.docs_dir, filename)
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(f"[Docs] Machine report saved: {filepath}")
            return filepath
        except Exception as e:
            print(f"[-] Failed to save machine report: {e}")
            return None
    
    def _generate_exploitation_summary(self, findings, commands):
        """Generate exploitation summary"""
        summary = {
            'initial_access': [],
            'privilege_escalation': [],
            'persistence': [],
            'loot_found': []
        }
        
        for finding in findings:
            if finding.get('severity') in ['Critical', 'High']:
                if 'command injection' in finding.get('type', '').lower():
                    summary['initial_access'].append(finding['type'])
                elif 'file upload' in finding.get('type', '').lower():
                    summary['initial_access'].append(finding['type'])
        
        # Analyze commands for privilege escalation
        for command in commands:
            cmd = command.get('command', '').lower()
            if 'sudo' in cmd or 'suid' in cmd or 'capabilities' in cmd:
                summary['privilege_escalation'].append(command['command'])
            elif 'passwd' in cmd or 'shadow' in cmd:
                summary['loot_found'].append('Password files accessed')
        
        return summary
    
    def generate_oscp_sections(self, machine_reports):
        """Generate OSCP exam report sections"""
        sections = {
            '1.0 Executive Summary': self._generate_executive_summary(machine_reports),
            '2.0 Methodology': self._generate_methodology(),
            '3.0 Information Gathering': self._generate_info_gathering(machine_reports),
            '4.0 Vulnerability Assessment': self._generate_vulnerability_assessment(machine_reports),
            '5.0 Exploitation': self._generate_exploitation_section(machine_reports),
            '6.0 Post-Exploitation': self._generate_post_exploitation(machine_reports),
            '7.0 Conclusion': self._generate_conclusion(machine_reports)
        }
        
        return sections
    
    def _generate_executive_summary(self, machine_reports):
        """Generate executive summary"""
        total_machines = len(machine_reports)
        total_points = sum(report.get('critical_findings', 0) * 25 for report in machine_reports)
        
        summary = f"""
This report documents the penetration test conducted against {total_machines} machines as part of the OSCP examination.

Key Findings:
- Total machines compromised: {total_machines}
- Estimated points: {total_points}
- Critical vulnerabilities found: {sum(report.get('critical_findings', 0) for report in machine_reports)}

The penetration test successfully identified and exploited multiple security vulnerabilities, including command injection, SQL injection, and file upload vulnerabilities.
"""
        return summary.strip()
    
    def _generate_methodology(self):
        """Generate methodology section"""
        methodology = """
The penetration test followed a structured methodology:

1. Information Gathering
   - Port scanning and service enumeration
   - Web application scanning
   - Directory and file enumeration

2. Vulnerability Assessment
   - Automated vulnerability scanning
   - Manual testing for OWASP Top 10 vulnerabilities
   - Authentication bypass testing

3. Exploitation
   - Command injection exploitation
   - SQL injection for data extraction
   - File upload for web shell deployment
   - Privilege escalation techniques

4. Post-Exploitation
   - Evidence collection
   - Documentation of findings
   - Proof collection for reporting
"""
        return methodology.strip()
    
    def _generate_info_gathering(self, machine_reports):
        """Generate information gathering section"""
        return "Information gathering details would be populated from scan results..."
    
    def _generate_vulnerability_assessment(self, machine_reports):
        """Generate vulnerability assessment section"""
        return "Vulnerability assessment details would be populated from scan findings..."
    
    def _generate_exploitation_section(self, machine_reports):
        """Generate exploitation section"""
        return "Exploitation details would be populated from successful exploits..."
    
    def _generate_post_exploitation(self, machine_reports):
        """Generate post-exploitation section"""
        return "Post-exploitation details would be populated from privilege escalation findings..."
    
    def _generate_conclusion(self, machine_reports):
        """Generate conclusion section"""
        return "Conclusion and recommendations would be generated based on all findings..."

if __name__ == "__main__":
    docs = AutoDocumentation()
    
    # Example usage
    docs.record_command("whoami", "root", "machine1")
    docs.record_finding({"type": "Command Injection", "severity": "Critical"}, "machine1")
    
    machine_report = docs.generate_machine_report(
        "Machine1", 
        "192.168.1.100",
        [{"type": "Command Injection", "severity": "Critical"}],
        [{"command": "whoami", "output": "root"}]
    )
    
    print("Auto-documentation system ready!")