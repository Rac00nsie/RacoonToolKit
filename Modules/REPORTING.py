"""
Reporting Module - Generate comprehensive penetration test reports

HACKER: Professional reports are critical for:
- Communicating findings to clients
- Documenting methodology for writeups
- Creating evidence for OSCP exam
- Sharing knowledge with team members

CODING: This module generates multiple report formats:
- HTML (interactive, pretty, shareable)
- Text (terminal output, logs)
- JSON (machine-readable, for other tools)
- Markdown (documentation, GitHub)
"""

import json
import os
from datetime import datetime
from pathlib import Path
from collections import defaultdict
from Modules.colors import success, error, info, warning, vuln, pwned

class ReportGenerator:
    """
    Generate penetration test reports from enumeration data
    
    HACKER: Reports should tell a story:
    1. What did we find? (services, users, shares)
    2. What's vulnerable? (weak creds, misconfigurations)
    3. What can we exploit? (attack paths, recommendations)
    
    CODING: Reads data from:
    - enumeration/{target_ip}/*.json (LDAP, SMB data)
    - enumeration/{target_ip}/*.txt (users, shares, SPNs)
    - enumeration/{target_ip}/loot_log.json (credentials, hashes)
    """
    
    def __init__(self, target):
        """
        Initialize report generator for a target
        
        Args:
            target: Target object with IP, hostname, domain, etc.
        """
        self.target = target
        self.target_ip = target.ip
        self.hostname = target.hostname or "Unknown"
        self.domain = target.domain or "WORKGROUP"
        
        #HACKER: Output directory for this target
        self.enum_dir = Path(f"enumeration/{self.target_ip}")
        self.report_dir = self.enum_dir / "reports"
        self.report_dir.mkdir(parents=True, exist_ok=True)
        
        #CODING: Data containers
        self.findings = defaultdict(list)  # Categorized findings
        self.vulnerabilities = []           # High-priority vulns
        self.credentials = []               # Valid credentials found
        self.hashes = []                    # Extracted hashes
        self.users = []                     # Enumerated users
        self.shares = []                    # SMB shares
        self.kerberoastable = []           # Kerberoastable accounts
        self.spidered_files = {}            #Spidered file structure

        
        print(info(f"[REPORT] Initialized for {self.target_ip} ({self.hostname})"))
    
    def collect_data(self):
        """
        Collect all enumeration data from files
        
        HACKER: Scan the enumeration directory and parse all JSON/TXT files
        This builds a complete picture of what we discovered
        
        CODING: Looks for:
        - loot_log.json (credentials, hashes)
        - ldap_*.json (LDAP enumeration)
        - smb_*.txt (SMB enumeration)
        - *_users.txt (user lists)
        - Kerberoastable_users.txt (SPNs)
        """
        print(info(f"[REPORT] Collecting data from {self.enum_dir}..."))
        
        #HACKER: Load loot log (credentials and hashes)
        self._load_loot_log()
        
        #HACKER: Load LDAP data
        self._load_ldap_data()
        
        #HACKER: Load SMB data
        self._load_smb_data()
        
        #HACKER: Load Kerberoastable accounts
        self._load_kerberoast_data()

        #HACKER: Load spidered files data
        self._load_spidered_files()
        
        #HACKER: Analyze findings and identify vulnerabilities
        self._analyze_findings()
        
        print(success(f"[REPORT] Data collection complete"))
        print(info(f"[REPORT]   - {len(self.credentials)} credentials found"))
        print(info(f"[REPORT]   - {len(self.hashes)} hashes extracted"))
        print(info(f"[REPORT]   - {len(self.users)} users enumerated"))
        print(info(f"[REPORT]   - {len(self.shares)} shares discovered"))
        print(info(f"[REPORT]   - {len(self.kerberoastable)} Kerberoastable accounts"))
        
        #HACKER: Count spidered files properly
        if self.spidered_files:
            total_files = sum(
                len(files) 
                for share in self.spidered_files.values() 
                for files in share.values()
            )
            print(info(f"[REPORT]   - {total_files} files spidered across {len(self.spidered_files)} shares"))
        
        print(info(f"[REPORT]   - {len(self.vulnerabilities)} vulnerabilities identified"))
    
    def _load_loot_log(self):
        """Load credentials and hashes from loot_log.json"""
        loot_file = self.enum_dir / "loot_log.json"
        if loot_file.exists():
            try:
                with open(loot_file) as f:
                    loot = json.load(f)
                    self.credentials = loot.get('credentials', [])
                    self.hashes = loot.get('hashes', [])
                    print(success(f"[REPORT] Loaded loot log: {len(self.credentials)} creds, {len(self.hashes)} hashes"))
            except Exception as e:
                print(error(f"[REPORT] Failed to load loot log: {e}"))
    
    def _load_ldap_data(self):
        """Load LDAP enumeration data"""
        #HACKER: Look for LDAP user files
        for json_file in self.enum_dir.glob("ldap_user_*.json"):
            try:
                with open(json_file) as f:
                    user_data = json.load(f)
                    self.users.append(user_data)
            except Exception as e:
                print(error(f"[REPORT] Failed to load {json_file}: {e}"))

    def _load_spidered_files(self):
        """Load spidered files data from JSON index"""
        spider_index = self.enum_dir / "smb_file_index.json"
        
        print(info(f"[REPORT] Looking for spider index at: {spider_index}"))
        
        if spider_index.exists():
            try:
                with open(spider_index) as f:
                    self.spidered_files = json.load(f)
                    
                    if not self.spidered_files:
                        print(warning("[REPORT] Spider index exists but is empty"))
                        return
                    
                    total_files = sum(
                        len(files) 
                        for share in self.spidered_files.values() 
                        for files in share.values()
                    )
                    print(success(f"[REPORT] Loaded spider index: {total_files} files across {len(self.spidered_files)} shares"))
                    
                    #HACKER: Debug - show what we loaded
                    for share_name, directories in self.spidered_files.items():
                        file_count = sum(len(files) for files in directories.values())
                        print(info(f"[REPORT]   - Share '{share_name}': {file_count} files"))
                        
            except Exception as e:
                print(error(f"[REPORT] Failed to load spider data: {e}"))
                import traceback
                traceback.print_exc()
                self.spidered_files = {}
        else:
            print(warning(f"[REPORT] Spider index not found: {spider_index}"))
            self.spidered_files = {}
    
    def _load_smb_data(self):
        """Load SMB enumeration data"""
        #HACKER: Load share list
        shares_file = self.enum_dir / "smb_shares.txt"
        if shares_file.exists():
            with open(shares_file) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('['):
                        self.shares.append(line)
        
        #HACKER: Load user list
        users_file = self.enum_dir / "smb_users.txt"
        if users_file.exists():
            with open(users_file) as f:
                for line in f:
                    username = line.strip()
                    if username and username not in [u.get('sAMAccountName') for u in self.users]:
                        self.users.append({'sAMAccountName': username, 'source': 'SMB'})
    
    def _load_kerberoast_data(self):
        """Load Kerberoastable accounts"""
        kerb_file = self.enum_dir / "ldap_kerberoastable_details.json"
        if kerb_file.exists():
            try:
                with open(kerb_file) as f:
                    self.kerberoastable = json.load(f)
                    print(success(f"[REPORT] Loaded {len(self.kerberoastable)} Kerberoastable accounts"))
            except Exception as e:
                print(error(f"[REPORT] Failed to load Kerberoast data: {e}"))
    
    def _analyze_findings(self):
        """
        Analyze collected data and identify vulnerabilities
        
        HACKER: This is where we turn raw data into actionable intelligence
        Look for common misconfigurations and attack vectors
        """
        #HACKER: Check for valid credentials (HIGH finding)
        if self.credentials:
            self.vulnerabilities.append({
                'severity': 'HIGH',
                'title': 'Valid Domain Credentials Obtained',
                'description': f'Successfully authenticated with {len(self.credentials)} credential pair(s)',
                'impact': 'Attacker can access domain resources and enumerate further',
                'remediation': 'Investigate how credentials were obtained. Implement strong password policy.',
                'evidence': [f"{c['username']}:{c['password']}" for c in self.credentials[:3]]  # Show first 3
            })
        
        #HACKER: Check for Kerberoastable accounts (HIGH finding)
        if self.kerberoastable:
            self.vulnerabilities.append({
                'severity': 'HIGH',
                'title': 'Kerberoastable Service Accounts',
                'description': f'Found {len(self.kerberoastable)} accounts with Service Principal Names (SPNs)',
                'impact': 'Attacker can request TGS tickets and crack passwords offline (no lockout risk)',
                'remediation': 'Use strong passwords (25+ characters) for service accounts. Consider gMSA.',
                'evidence': [k['username'] for k in self.kerberoastable if not k['username'].endswith('$')]
            })
        
        #HACKER: Check for extracted hashes (CRITICAL finding)
        if self.hashes:
            self.vulnerabilities.append({
                'severity': 'CRITICAL',
                'title': 'Password Hashes Extracted',
                'description': f'Extracted {len(self.hashes)} password hashes for offline cracking',
                'impact': 'Attacker can crack passwords offline and gain unauthorized access',
                'remediation': 'Force password reset for affected accounts. Investigate breach source.',
                'evidence': [f"{h['username']} ({h['hash_type']})" for h in self.hashes[:5]]
            })
        
        #HACKER: Check for readable shares (MEDIUM finding)
        readable_shares = [s for s in self.shares if 'read=YES' in s.lower()]
        if readable_shares:
            self.vulnerabilities.append({
                'severity': 'MEDIUM',
                'title': 'Accessible SMB Shares',
                'description': f'Found {len(readable_shares)} readable SMB shares',
                'impact': 'Potential information disclosure via accessible file shares',
                'remediation': 'Review share permissions. Apply principle of least privilege.',
                'evidence': readable_shares[:5]
            })
        
        #HACKER: Check for writable shares (HIGH finding)
        writable_shares = [s for s in self.shares if 'write=YES' in s.lower()]
        if writable_shares:
            self.vulnerabilities.append({
                'severity': 'HIGH',
                'title': 'Writable SMB Shares',
                'description': f'Found {len(writable_shares)} writable SMB shares',
                'impact': 'Attacker can plant malicious files, modify data, or stage attacks',
                'remediation': 'Remove write access unless absolutely necessary. Monitor for changes.',
                'evidence': writable_shares
            })
        
        #HACKER: Sort vulnerabilities by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        self.vulnerabilities.sort(key=lambda x: severity_order.get(x['severity'], 99))
    
    def generate_html_report(self):
        """
        Generate beautiful HTML report with Bootstrap styling
        
        HACKER: HTML reports are perfect for:
        - Client presentations
        - Sharing with team
        - Portfolio/writeups
        - OSCP exam documentation
        """
        report_file = self.report_dir / f"report_{self.target_ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        
        print(info(f"[REPORT] Generating HTML report..."))
        
        html = self._build_html()
        
        with open(report_file, 'w') as f:
            f.write(html)
        
        print(success(f"[REPORT] HTML report saved: {report_file}"))
        print(info(f"[REPORT] Open with: firefox {report_file}"))
        
        return report_file
    
    def _build_html(self):
        """Build HTML report content"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        return f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Penetration Test Report - {self.target_ip}</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        body {{ padding: 20px; background-color: #f8f9fa; }}
        .severity-CRITICAL {{ background-color: #dc3545; color: white; }}
        .severity-HIGH {{ background-color: #fd7e14; color: white; }}
        .severity-MEDIUM {{ background-color: #ffc107; color: black; }}
        .severity-LOW {{ background-color: #0dcaf0; color: black; }}
        .severity-INFO {{ background-color: #6c757d; color: white; }}
        .code-block {{ background-color: #2d2d2d; color: #f8f8f2; padding: 15px; border-radius: 5px; overflow-x: auto; }}
        .finding-card {{ margin-bottom: 20px; border-left: 5px solid; }}
        .stats-card {{ text-align: center; padding: 20px; }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="card mb-4">
            <div class="card-body">
                <h1 class="card-title">🎯 Penetration Test Report</h1>
                <hr>
                <div class="row">
                    <div class="col-md-6">
                        <p><strong>Target IP:</strong> {self.target_ip}</p>
                        <p><strong>Hostname:</strong> {self.hostname}</p>
                        <p><strong>Domain:</strong> {self.domain}</p>
                    </div>
                    <div class="col-md-6">
                        <p><strong>Report Generated:</strong> {timestamp}</p>
                        <p><strong>Scan Type:</strong> Active Directory Enumeration</p>
                        <p><strong>Vulnerabilities Found:</strong> <span class="badge bg-danger">{len(self.vulnerabilities)}</span></p>
                    </div>
                </div>
            </div>
        </div>

        <!-- Statistics -->
        <div class="row mb-4">
            <div class="col-md-3">
                <div class="card stats-card">
                    <h3 class="text-primary">{len(self.credentials)}</h3>
                    <p>Valid Credentials</p>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card stats-card">
                    <h3 class="text-danger">{len(self.hashes)}</h3>
                    <p>Hashes Extracted</p>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card stats-card">
                    <h3 class="text-info">{len(self.users)}</h3>
                    <p>Users Enumerated</p>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card stats-card">
                    <h3 class="text-warning">{sum(len(files) for share in self.spidered_files.values() for files in share.values()) if self.spidered_files else 0}</h3>
                    <p>Files Spidered</p>
                </div>
            </div>
        </div>

        <!-- Executive Summary -->
        <div class="card mb-4">
            <div class="card-header bg-primary text-white">
                <h3>📋 Executive Summary</h3>
            </div>
            <div class="card-body">
                <p>Automated enumeration identified <strong>{len(self.vulnerabilities)} security findings</strong> on target {self.target_ip} ({self.hostname}.{self.domain}).</p>
                {self._html_executive_summary()}
            </div>
        </div>

        <!-- Vulnerabilities -->
        <div class="card mb-4">
            <div class="card-header bg-danger text-white">
                <h3>🚨 Vulnerabilities</h3>
            </div>
            <div class="card-body">
                {self._html_vulnerabilities()}
            </div>
        </div>

        <!-- Credentials -->
        {self._html_credentials_section()}

        <!-- Kerberoastable Accounts -->
        {self._html_kerberoast_section()}

        <!-- Spidered Files -->
        {self._html_spidered_files_section()}

        <!-- Users -->
        {self._html_users_section()}

        <!-- Shares -->
        {self._html_shares_section()}

        <!-- Recommendations -->
        <div class="card mb-4">
            <div class="card-header bg-success text-white">
                <h3>✅ Recommendations</h3>
            </div>
            <div class="card-body">
                {self._html_recommendations()}
            </div>
        </div>

        <!-- Footer -->
        <div class="text-center text-muted mt-4">
            <p>Generated by Native Python AD Enumeration Tool</p>
            <p>Report ID: {self.target_ip}_{datetime.now().strftime('%Y%m%d%H%M%S')}</p>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
"""
    
    def _html_executive_summary(self):
        """Generate executive summary HTML"""
        if not self.vulnerabilities:
            return "<p class='text-success'>No critical vulnerabilities identified.</p>"
        
        critical = sum(1 for v in self.vulnerabilities if v['severity'] == 'CRITICAL')
        high = sum(1 for v in self.vulnerabilities if v['severity'] == 'HIGH')
        medium = sum(1 for v in self.vulnerabilities if v['severity'] == 'MEDIUM')
        
        summary = f"""
        <ul>
            <li><span class="badge severity-CRITICAL">CRITICAL</span> {critical} finding(s)</li>
            <li><span class="badge severity-HIGH">HIGH</span> {high} finding(s)</li>
            <li><span class="badge severity-MEDIUM">MEDIUM</span> {medium} finding(s)</li>
        </ul>
        <p><strong>Primary Risk:</strong> {self.vulnerabilities[0]['title'] if self.vulnerabilities else 'None'}</p>
        """
        return summary
    
    def _html_vulnerabilities(self):
        """Generate vulnerabilities section HTML"""
        if not self.vulnerabilities:
            return "<p class='text-success'>No vulnerabilities found.</p>"
        
        html = ""
        for idx, vuln in enumerate(self.vulnerabilities, 1):
            evidence = "<br>".join(f"• {e}" for e in vuln.get('evidence', []))
            html += f"""
            <div class="card finding-card border-{self._severity_color(vuln['severity'])} mb-3">
                <div class="card-header">
                    <span class="badge severity-{vuln['severity']}">{vuln['severity']}</span>
                    <strong>Finding #{idx}: {vuln['title']}</strong>
                </div>
                <div class="card-body">
                    <p><strong>Description:</strong> {vuln['description']}</p>
                    <p><strong>Impact:</strong> {vuln['impact']}</p>
                    <p><strong>Remediation:</strong> {vuln['remediation']}</p>
                    {f"<p><strong>Evidence:</strong><br>{evidence}</p>" if evidence else ""}
                </div>
            </div>
            """
        return html
    
    def _html_credentials_section(self):
        """Generate credentials section"""
        if not self.credentials:
            return ""
        
        rows = ""
        for cred in self.credentials:
            rows += f"""
            <tr>
                <td>{cred.get('username', 'N/A')}</td>
                <td><code>{cred.get('password', 'N/A')}</code></td>
                <td>{cred.get('source', 'N/A')}</td>
                <td>{cred.get('timestamp', 'N/A')}</td>
            </tr>
            """
        
        return f"""
        <div class="card mb-4">
            <div class="card-header bg-success text-white">
                <h3>🔑 Valid Credentials</h3>
            </div>
            <div class="card-body">
                <table class="table table-striped">
                    <thead>
                        <tr>
                            <th>Username</th>
                            <th>Password</th>
                            <th>Source</th>
                            <th>Discovered</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </div>
        """
    
    def _html_kerberoast_section(self):
        """Generate Kerberoastable accounts section"""
        if not self.kerberoastable:
            return ""
        
        rows = ""
        for account in self.kerberoastable:
            if account['username'].endswith('$'):
                continue  # Skip machine accounts
            
            spns = "<br>".join(f"• {spn}" for spn in account.get('spns', []))
            rows += f"""
            <tr>
                <td><strong>{account['username']}</strong></td>
                <td>{spns}</td>
                <td>{account.get('pwd_last_set', 'Unknown')}</td>
            </tr>
            """
        
        return f"""
        <div class="card mb-4">
            <div class="card-header bg-warning text-dark">
                <h3>🎫 Kerberoastable Accounts</h3>
            </div>
            <div class="card-body">
                <p class="alert alert-warning">These accounts can be Kerberoasted (offline password cracking)</p>
                <table class="table table-striped">
                    <thead>
                        <tr>
                            <th>Username</th>
                            <th>Service Principal Names (SPNs)</th>
                            <th>Password Last Set</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </div>
        """
    
    def _html_spidered_files_section(self):
        """Generate spidered files section"""
        if not self.spidered_files:
            return ""
        
        #HACKER: Count total files
        total_files = sum(
            len(files) 
            for share in self.spidered_files.values() 
            for files in share.values()
        )
        
        #HACKER: Build directory tree HTML
        tree_html = ""
        for share_name in sorted(self.spidered_files.keys()):
            share_data = self.spidered_files[share_name]
            
            tree_html += f"""
            <div class="card mb-2">
                <div class="card-header bg-secondary text-white">
                    <strong>\\\\{self.target_ip}\\{share_name}</strong>
                </div>
                <div class="card-body">
            """
            
            for directory in sorted(share_data.keys()):
                files = share_data[directory]
                dir_display = directory if directory else "(root)"
                
                tree_html += f"""
                <details>
                    <summary><strong>{dir_display}/</strong> ({len(files)} files)</summary>
                    <ul class="list-unstyled ms-3">
                """
                
                for filename in sorted(files):
                    #HACKER: Highlight interesting files
                    if any(pattern in filename.lower() for pattern in ['password', 'secret', 'config', 'key']):
                        tree_html += f'<li>📄 <span class="text-danger"><strong>{filename}</strong></span></li>'
                    else:
                        tree_html += f'<li>📄 {filename}</li>'
                
                tree_html += """
                    </ul>
                </details>
                """
            
            tree_html += """
                </div>
            </div>
            """
        
        return f"""
        <div class="card mb-4">
            <div class="card-header bg-secondary text-white">
                <h3>📂 Spidered Files ({total_files} files)</h3>
            </div>
            <div class="card-body">
                <p class="alert alert-info">Files downloaded from SMB shares. Red highlights indicate potentially sensitive files.</p>
                {tree_html}
            </div>
        </div>
        """
    
    def _html_users_section(self):
        """Generate users section"""
        if not self.users:
            return ""
        
        rows = ""
        for user in self.users[:50]:  # Limit to 50 users
            username = user.get('sAMAccountName', user.get('cn', 'Unknown'))
            description = user.get('description', 'N/A')
            source = user.get('source', 'LDAP')
            rows += f"""
            <tr>
                <td>{username}</td>
                <td>{description}</td>
                <td>{source}</td>
            </tr>
            """
        
        return f"""
        <div class="card mb-4">
            <div class="card-header bg-info text-white">
                <h3>👥 Enumerated Users ({len(self.users)} total)</h3>
            </div>
            <div class="card-body">
                <table class="table table-sm table-striped">
                    <thead>
                        <tr>
                            <th>Username</th>
                            <th>Description</th>
                            <th>Source</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
                {f"<p class='text-muted'>Showing first 50 users. Total: {len(self.users)}</p>" if len(self.users) > 50 else ""}
            </div>
        </div>
        """
    
    def _html_shares_section(self):
        """Generate SMB shares section"""
        if not self.shares:
            return ""
        
        rows = ""
        for share in self.shares:
            rows += f"<tr><td>{share}</td></tr>"
        
        return f"""
        <div class="card mb-4">
            <div class="card-header bg-secondary text-white">
                <h3>📁 SMB Shares</h3>
            </div>
            <div class="card-body">
                <table class="table table-sm table-striped">
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </div>
        """
    
    def _html_recommendations(self):
        """Generate recommendations HTML"""
        recommendations = [
            "Implement strong password policy (minimum 25 characters for service accounts)",
            "Use Group Managed Service Accounts (gMSA) for service accounts",
            "Enable Advanced Audit Policy for suspicious activity detection",
            "Review and restrict SMB share permissions",
            "Implement least privilege access model",
            "Monitor for Kerberoasting attempts (Event ID 4769)",
            "Force password reset for compromised accounts",
            "Consider implementing LAPS for local admin passwords",
        ]
        
        items = "".join(f"<li>{rec}</li>" for rec in recommendations)
        return f"<ol>{items}</ol>"
    
    def _severity_color(self, severity):
        """Map severity to Bootstrap color"""
        return {
            'CRITICAL': 'danger',
            'HIGH': 'warning',
            'MEDIUM': 'info',
            'LOW': 'secondary',
            'INFO': 'light'
        }.get(severity, 'secondary')
    
    def generate_text_report(self):
        """Generate simple text report for terminal/logs"""
        report_file = self.report_dir / f"report_{self.target_ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
        with open(report_file, 'w') as f:
            f.write(self._build_text_report())
        
        print(success(f"[REPORT] Text report saved: {report_file}"))
        return report_file
    
    def _build_text_report(self):
        """Build text report content"""
        lines = []
        lines.append("=" * 80)
        lines.append(f"PENETRATION TEST REPORT - {self.target_ip}".center(80))
        lines.append("=" * 80)
        lines.append(f"Target: {self.target_ip} ({self.hostname}.{self.domain})")
        lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 80)
        lines.append("")
        
        #HACKER: Statistics
        lines.append("STATISTICS:")
        lines.append(f"  - Valid Credentials: {len(self.credentials)}")
        lines.append(f"  - Hashes Extracted: {len(self.hashes)}")
        lines.append(f"  - Users Enumerated: {len(self.users)}")
        lines.append(f"  - Kerberoastable Accounts: {len(self.kerberoastable)}")
        
        #HACKER: Add spidered files count
        if self.spidered_files:
            total_files = sum(len(files) for share in self.spidered_files.values() for files in share.values())
            lines.append(f"  - Files Spidered: {total_files} across {len(self.spidered_files)} shares")
        
        lines.append(f"  - Vulnerabilities: {len(self.vulnerabilities)}")
        lines.append("")
        
        #HACKER: Spidered Files Section
        if self.spidered_files:
            lines.append("SPIDERED FILES:")
            for share_name in sorted(self.spidered_files.keys()):
                share_data = self.spidered_files[share_name]
                file_count = sum(len(files) for files in share_data.values())
                lines.append(f"\n  [{share_name}] ({file_count} files)")
                
                for directory in sorted(share_data.keys()):
                    files = share_data[directory]
                    dir_display = directory if directory else "(root)"
                    lines.append(f"    {dir_display}/ ({len(files)} files)")
                    
                    # Show first 10 files per directory
                    for filename in sorted(files)[:10]:
                        lines.append(f"      - {filename}")
                    
                    if len(files) > 10:
                        lines.append(f"      ... and {len(files) - 10} more files")
            lines.append("")
        
        #HACKER: Vulnerabilities
        if self.vulnerabilities:
            lines.append("VULNERABILITIES:")
            for idx, vuln in enumerate(self.vulnerabilities, 1):
                lines.append(f"\n[{vuln['severity']}] Finding #{idx}: {vuln['title']}")
                lines.append(f"  Description: {vuln['description']}")
                lines.append(f"  Impact: {vuln['impact']}")
                lines.append(f"  Remediation: {vuln['remediation']}")
                if vuln.get('evidence'):
                    lines.append(f"  Evidence:")
                    for evidence in vuln['evidence'][:5]:
                        lines.append(f"    - {evidence}")
            lines.append("")
        
        return "\n".join(lines)
    
    def generate_all_reports(self):
        """Generate all report formats"""
        print(info("[REPORT] Generating all report formats..."))
        
        self.collect_data()
        
        html_file = self.generate_html_report()
        text_file = self.generate_text_report()
        
        print(success("[REPORT] All reports generated successfully!"))
        print(info(f"[REPORT] HTML: {html_file}"))
        print(info(f"[REPORT] Text: {text_file}"))
        
        return {
            'html': html_file,
            'text': text_file
        }