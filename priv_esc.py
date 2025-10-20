# src/priv_esc.py
import requests
import re

class PrivEscChecker:
    def __init__(self, session, shell_url=None):
        self.session = session
        self.shell_url = shell_url
    
    def check_linux_priv_esc(self, command_executor):
        """Check Linux privilege escalation vectors"""
        checks = []
        
        print("[PrivEsc] Checking Linux privilege escalation vectors...")
        
        # SUID files
        suid_result = command_executor("find / -perm -4000 2>/dev/null")
        if suid_result and 'bin' in suid_result:
            suspicious_suid = [line for line in suid_result.split('\n') if any(app in line for app in ['bash', 'sh', 'python', 'perl', 'ruby', 'find', 'nmap', 'vim', 'nano'])]
            if suspicious_suid:
                checks.append({
                    'type': 'SUID Privilege Escalation',
                    'severity': 'High',
                    'description': 'Suspicious SUID files found',
                    'evidence': f'Files: {", ".join(suspicious_suid[:3])}',
                    'commands': [
                        'ls -la /path/to/suid/file',
                        'sudo -l',
                        'getcap -r / 2>/dev/null'
                    ]
                })
        
        # Sudo permissions
        sudo_result = command_executor("sudo -l")
        if sudo_result and 'may run' in sudo_result.lower():
            checks.append({
                'type': 'Sudo Privilege Escalation',
                'severity': 'High', 
                'description': 'User has sudo permissions',
                'evidence': f'Sudo -l output: {sudo_result[:200]}...',
                'commands': [
                    'sudo -l',
                    'check GTFOBins for allowed commands: https://gtfobins.github.io/'
                ]
            })
        
        # Capabilities
        caps_result = command_executor("getcap -r / 2>/dev/null")
        if caps_result and len(caps_result) > 10:
            checks.append({
                'type': 'Linux Capabilities',
                'severity': 'Medium',
                'description': 'Files with capabilities found',
                'evidence': f'Capabilities: {caps_result[:200]}...'
            })
        
        # Cron jobs
        cron_result = command_executor("cat /etc/crontab")
        if cron_result and 'run-parts' in cron_result:
            checks.append({
                'type': 'Cron Job Privilege Escalation',
                'severity': 'Medium',
                'description': 'Cron jobs found',
                'evidence': 'Crontab file accessible'
            })
        
        # World-writable files
        writable_result = command_executor("find / -perm -2 -type f 2>/dev/null | head -20")
        if writable_result and 'etc' in writable_result:
            checks.append({
                'type': 'World Writable Files',
                'severity': 'Medium',
                'description': 'World-writable files found',
                'evidence': f'Files: {writable_result[:200]}...'
            })
        
        # Kernel version (for known exploits)
        kernel_result = command_executor("uname -a")
        if kernel_result:
            checks.append({
                'type': 'Kernel Version',
                'severity': 'Informational',
                'description': 'Kernel information',
                'evidence': f'Kernel: {kernel_result}',
                'commands': [
                    'searchsploit kernel_version',
                    'check Linux Exploit Suggester'
                ]
            })
        
        return checks
    
    def check_windows_priv_esc(self, command_executor):
        """Check Windows privilege escalation vectors"""
        checks = []
        
        print("[PrivEsc] Checking Windows privilege escalation vectors...")
        
        # System info
        system_result = command_executor("systeminfo")
        if system_result and 'OS Name' in system_result:
            checks.append({
                'type': 'Windows System Info',
                'severity': 'Informational',
                'description': 'Windows system information',
                'evidence': f'System info: {system_result[:200]}...'
            })
        
        # User privileges
        whoami_result = command_executor("whoami /priv")
        if whoami_result and 'SeDebugPrivilege' in whoami_result:
            checks.append({
                'type': 'Windows Privileges',
                'severity': 'High',
                'description': 'Potentially dangerous privileges',
                'evidence': f'Privileges: {whoami_result[:200]}...'
            })
        
        # Services
        services_result = command_executor("wmic service get name,displayname,pathname,startmode 2>nul | findstr /i auto | findstr /i /v \"C:\\Windows\\\\\" 2>nul")
        if services_result:
            checks.append({
                'type': 'Windows Services',
                'severity': 'Medium',
                'description': 'Non-standard auto-start services',
                'evidence': f'Services: {services_result[:200]}...'
            })
        
        # AlwaysInstallElevated
        install_result = command_executor("reg query HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated 2>nul")
        if install_result and '0x1' in install_result:
            checks.append({
                'type': 'AlwaysInstallElevated',
                'severity': 'High',
                'description': 'AlwaysInstallElevated enabled',
                'evidence': 'AlwaysInstallElevated registry key set to 1'
            })
        
        return checks
    
    def check_via_web_shell(self):
        """Check privilege escalation via web shell"""
        checks = []
        
        if not self.shell_url:
            return checks
        
        def execute_via_web(cmd):
            try:
                response = self.session.get(f"{self.shell_url}?cmd={requests.utils.quote(cmd)}", timeout=10)
                return response.text
            except:
                return None
        
        # Detect OS
        os_check = execute_via_web("uname -a || ver")
        if os_check:
            if 'linux' in os_check.lower() or 'unix' in os_check.lower():
                checks.extend(self.check_linux_priv_esc(execute_via_web))
            elif 'windows' in os_check.lower():
                checks.extend(self.check_windows_priv_esc(execute_via_web))
        
        return checks

if __name__ == "__main__":
    import requests
    checker = PrivEscChecker(requests.Session())
    # This module is designed to be used with an active shell
    print("Privilege escalation checker loaded - requires active shell for full functionality")