"""
Workflow Manager - Orchestrates all enumeration phases

HACKER: This is the BRAIN of the operation. It knows:
- What order to run modules (SMB → Files → LDAP → Kerberos)
- When to skip modules (no creds = skip authenticated scans)
- How to pass data between modules (usernames from files → password spray)
- What to do with results (generate reports)

CODING: Main.py just calls WorkflowManager.run() - all logic lives here
This makes testing easier and keeps main.py clean
"""

from .colors import success, error, info, warning, vuln, pwned, banner, header
from .SMB_methods import SMBScanner
from .LDAP_methods import LDAPScanner
from .KERBEROS_methods import KerberosScanner
from .FILE_methods import FileManager
from .REPORTING import ReportGenerator
import traceback

class WorkflowManager:
    """
    Orchestrates all enumeration workflows for a target
    
    HACKER: Think of this as your "attack playbook" - it decides
    what to run, when to run it, and what to do with results
    
    CODING: Keeps all workflow logic in one place instead of scattered
    across main.py and individual modules
    """
    
    def __init__(self, target, args):
        """
        Initialize workflow manager
        
        Args:
            target: Target object with IP and discovered info
            args: Command line arguments from argparse
        """
        self.target = target
        self.args = args
        self.results = {
            'smb': None,
            'ldap': None,
            'kerberos': None,
            'files': None,
            'report': None
        }
        
        # Get list of open ports for quick checks
        self.open_ports = [s['port'] for s in target.services]
        
        print(success(f"[WORKFLOW] Initialized for target: {target.ip}"))
    
    def _should_run_smb(self):
        """Check if SMB enumeration should run"""
        return (self.args.all or self.args.smb) and 445 in self.open_ports
    
    def _should_run_ldap(self):
        """Check if LDAP enumeration should run"""
        return (self.args.all or self.args.ldap) and (389 in self.open_ports or 636 in self.open_ports)
    
    def _should_run_kerberos(self):
        """Check if Kerberos attacks should run"""
        return (self.args.all or self.args.kerberos) and (88 in self.open_ports or 464 in self.open_ports)
    
    def _should_run_spider(self):
        """Check if spider should run"""
        return (self.args.all or self.args.spider) and 445 in self.open_ports
    
    def _has_credentials(self):
        """Check if we have any credentials available"""
        return (self.target.users and self.target.passwords) or \
               (hasattr(self.target, 'valid_creds') and self.target.valid_creds)
    
    def _get_credentials(self):
        """Get the first available credential pair"""
        if self.target.users and self.target.passwords:
            return self.target.users[0], self.target.passwords[0]
        elif hasattr(self.target, 'valid_creds') and self.target.valid_creds:
            return self.target.valid_creds[0]
        return None, None
    
    def run_full_enumeration(self):
        """
        Execute complete enumeration workflow
        
        HACKER: This is the FULL OSCP enumeration chain:
        1. SMB enumeration (shares, users, policies)
        2. Spider shares if enabled (download files)
        3. File analysis (extract metadata, find secrets)
        4. LDAP enumeration (AD structure, users, groups)
        5. Kerberos attacks (ASREProast, Kerberoast)
        6. Generate comprehensive report
        
        Returns:
            Dictionary with all results
        """
        print("")
        print(header("="*80))
        print(header(f"STARTING FULL ENUMERATION: {self.target.ip}".center(80)))
        print(header("="*80))
        
        #HACKER: Phase 1 - SMB Enumeration
        if self._should_run_smb():
            print("")
            print(info("="*60))
            print(info("PHASE 1: SMB Enumeration".center(60)))
            print(info("="*60))
            
            self.results['smb'] = self._run_smb_phase()
        
        #HACKER: Phase 2 - File Analysis (if spider ran)
        if self._should_run_spider() and self.results['smb']:
            print("")
            print(info("="*60))
            print(info("PHASE 2: File Analysis".center(60)))
            print(info("="*60))
            
            self.results['files'] = self._run_file_analysis_phase()
        
        #HACKER: Phase 3 - LDAP Enumeration (if credentials available)
        if self._should_run_ldap():
            if self._has_credentials():
                print("")
                print(info("="*60))
                print(info("PHASE 3: LDAP/AD Enumeration".center(60)))
                print(info("="*60))
                
                self.results['ldap'] = self._run_ldap_phase()
            else:
                print(warning("[WORKFLOW] Skipping LDAP - no credentials available"))
        
        #HACKER: Phase 4 - Kerberos Attacks
        if self._should_run_kerberos():
            print("")
            print(info("="*60))
            print(info("PHASE 4: Kerberos Attacks".center(60)))
            print(info("="*60))
            
            self.results['kerberos'] = self._run_kerberos_phase()
        
        #HACKER: Phase 5 - Final Report Generation
        print("")
        print(info("="*60))
        print(info("PHASE 5: Report Generation".center(60)))
        print(info("="*60))
        
        self.results['report'] = self._generate_final_report()
        
        #HACKER: Summary of what we found
        self._print_final_summary()
        
        return self.results
    
    def _run_smb_phase(self):
        """
        Execute SMB enumeration phase
        
        HACKER: SMB gives us:
        - Share enumeration (what's accessible?)
        - User enumeration (who exists?)
        - Policy information (password policy, SMB signing)
        - Downloaded files (if spider enabled)
        
        Returns:
            SMB results dictionary
        """
        try:
            print(info("[SMB] Initializing SMB scanner..."))
            
            #CODING: Create SMB scanner with target object
            smb_scanner = SMBScanner(self.target)
            
            #HACKER: Check SMB signing
            print(info("[SMB] Checking SMB signing status..."))
            smb_scanner.check_signing()
            
            #HACKER: Validate credentials if provided
            if self._has_credentials():
                username, password = self._get_credentials()
                print(info(f"[SMB] Validating credentials: {username}..."))
                is_valid = smb_scanner.validate_credentials(
                    username=username,
                    password=password,
                    domain=self.args.domain or ""
                )
                
                if is_valid:
                    print(success(f"[SMB] Valid credentials: {username}"))
                else:
                    print(warning("[SMB] Credentials validation failed"))
            
            #HACKER: Enumerate shares
            print(info("[SMB] Enumerating shares..."))
            shares = smb_scanner.list_shares()
            
            if shares:
                print(success(f"[SMB] Found {len(shares)} shares"))
            
            #HACKER: Enumerate users if we have creds
            if self._has_credentials():
                username, password = self._get_credentials()
                print(info("[SMB] Enumerating domain users via SAMR..."))
                smb_scanner.enumerate_users_samr(
                    username=username,
                    password=password,
                    domain=self.args.domain or ""
                )
            
            #HACKER: Spider shares if enabled
            spider_results = None
            if self._should_run_spider():
                print(info("[SMB] Starting share spider..."))
                print(info(f"[SMB] Max file size: {self.args.max_spider_size}MB"))
                print(info(f"[SMB] Max depth: {self.args.spider_depth}"))
                
                spider_results = smb_scanner.spider_shares(
                    max_file_size_mb=self.args.max_spider_size,
                    max_depth=self.args.spider_depth,
                    download_extensions=self._parse_extensions()
                )
                
                if spider_results and spider_results.get('downloaded_files'):
                    print(pwned(f"[SMB] Downloaded {len(spider_results['downloaded_files'])} files!"))
                    print(info(f"[SMB] Files saved to: enumeration/{self.target.ip}/spidered_files/"))
            
            return {
                'shares': shares,
                'spider_results': spider_results,
                'scanner': smb_scanner
            }
            
        except Exception as e:
            print(error(f"[SMB] Phase failed: {e}"))
            traceback.print_exc()
            return None
    
    def _run_file_analysis_phase(self):
        """
        Execute file analysis phase
        
        HACKER: After spider downloads files, we need to:
        - Import and catalog all files
        - Extract metadata (usernames, software versions)
        - Scan for secrets (passwords, API keys)
        - Identify quick wins (KeePass DBs, private keys)
        
        Returns:
            File analysis results dictionary
        """
        try:
            print(info("[FILE] Initializing file manager..."))
            file_manager = FileManager(self.target)
            
            #HACKER: Import all spidered files
            print(info(f"[FILE] Importing files (parse limit: {self.args.max_spider_size}MB)..."))
            import_stats = file_manager.import_from_spider(
                max_parse_size_mb=self.args.max_spider_size,
                skip_extensions=['.exe', '.dll', '.sys', '.msi', '.bin'],
                parse_files=True
            )
            
            #HACKER: Show import summary
            print("")
            print(success("[FILE] Import complete:"))
            print(info(f"[FILE]   Files discovered: {import_stats['total']}"))
            print(info(f"[FILE]   Files parsed: {import_stats['parsed']} ({import_stats['parsed_size_mb']:.2f} MB)"))
            print(info(f"[FILE]   Files tracked only: {import_stats['tracked_only']}"))
            if import_stats['skipped'] > 0:
                print(info(f"[FILE]   Files skipped: {import_stats['skipped']}"))
            
            #HACKER: Analyze all files
            analysis_results = file_manager.analyze_all_files(show_console_output=True)
            
            #HACKER: Surface quick wins
            quick_wins = file_manager.quick_wins()
            
            #HACKER: Generate file reports
            print("")
            print(info("[FILE] Generating detailed reports..."))
            file_manager.generate_report()
            
            print("")
            print(success("="*60))
            print(success("[FILE] File analysis complete!".center(60)))
            print(success("="*60))
            print(info("[FILE] Reports saved:"))
            print(info(f"[FILE]   - enumeration/{self.target.ip}/files/file_analysis_report.txt"))
            print(info(f"[FILE]   - enumeration/{self.target.ip}/files/file_metadata.json"))
            print(info("[FILE] Secrets: Check for .secrets.json files next to originals"))
            print("")
            
            return {
                'import_stats': import_stats,
                'analysis_results': analysis_results,
                'quick_wins': quick_wins,
                'file_manager': file_manager
            }
            
        except Exception as e:
            print(error(f"[FILE] Phase failed: {e}"))
            traceback.print_exc()
            return None
    
    def _run_ldap_phase(self):
        """
        Execute LDAP enumeration phase
        
        HACKER: LDAP gives us:
        - Domain structure (OUs, containers)
        - All domain users
        - All domain groups
        - Group memberships
        - User attributes (description fields with passwords!)
        
        Returns:
            LDAP results dictionary
        """
        try:
            print(info("[LDAP] Initializing LDAP scanner..."))
            
            username, password = self._get_credentials()
            
            ldap_scanner = LDAPScanner(target=self.target)
            
            #HACKER: Validate credentials and connect
            print(info(f"[LDAP] Validating credentials: {username}..."))
            if not ldap_scanner.validate_credentials(username, password, self.args.domain or ''):
                print(error("[LDAP] Credential validation failed"))
                return None
            
            print(success(f"[LDAP] Authenticated as {username}"))
            
            #HACKER: Enumerate all domain users (including machine accounts)
            #Gets complete user list for password spraying, privilege analysis
            print(info("[LDAP] Enumerating all domain users..."))
            all_users = ldap_scanner.enumerate_users(include_computers=True)
            
            #HACKER: Find Kerberoastable accounts
            #This is the most valuable LDAP operation for offensive testing
            print(info("[LDAP] Finding Kerberoastable accounts..."))
            kerb_users = ldap_scanner.find_kerberoastable_accounts()
            
            if kerb_users:
                print(pwned(f"[LDAP] Found {len(kerb_users)} Kerberoastable accounts!"))
            
            return {
                'scanner': ldap_scanner,
                'all_users': all_users,
                'kerberoastable_users': kerb_users
            }
            
        except Exception as e:
            print(error(f"[LDAP] Phase failed: {e}"))
            traceback.print_exc()
            return None
    
    def _run_kerberos_phase(self):
        """
        Execute Kerberos attack phase
        
        HACKER: Kerberos attacks:
        - ASREProast (users without pre-auth)
        - Kerberoast (service accounts)
        - Get TGTs for valid users
        
        Returns:
            Kerberos results dictionary
        """
        try:
            print(info("[KERBEROS] Initializing Kerberos scanner..."))
            
            #HACKER: Need domain for Kerberos
            if not self.args.domain and not self.target.domain:
                print(warning("[KERBEROS] No domain specified, skipping Kerberos attacks"))
                return None
            
            domain = self.args.domain or self.target.domain
            username, password = self._get_credentials()
            
            kerb_scanner = KerberosScanner(
                target=self.target,
                domain=domain,
                username=username,
                password=password
            )
            
            #HACKER: Request TGT if we have creds
            if self._has_credentials():
                print(info("[KERBEROS] Requesting TGT..."))
                if kerb_scanner.request_tgt():
                    print(success("[KERBEROS] TGT acquired successfully"))
                    
                    #HACKER: Kerberoast all service accounts
                    if self.args.kerberoast or self.args.all:
                        print(info("[KERBEROS] Attempting Kerberoast attack..."))
                        
                        #HACKER: Get Kerberoastable users from LDAP phase
                        kerberoastable_users = []
                        if self.results.get('ldap') and self.results['ldap'].get('kerberoastable_users'):
                            kerberoastable_users = self.results['ldap']['kerberoastable_users']
                        
                        if kerberoastable_users:
                            kerb_scanner.kerberoast_all(kerberoastable_users)
                        else:
                            print(warning("[KERBEROS] No Kerberoastable users found (run LDAP phase first)"))
            
            return {
                'scanner': kerb_scanner
            }
            
        except Exception as e:
            print(error(f"[KERBEROS] Phase failed: {e}"))
            traceback.print_exc()
            return None
    
    def _generate_final_report(self):
        """
        Generate comprehensive final report
        
        HACKER: This consolidates EVERYTHING we found:
        - All credentials
        - All users
        - All vulnerabilities
        - All findings
        - Quick reference for exploitation
        
        Returns:
            Report file paths
        """
        try:
            print(info("[REPORT] Generating comprehensive report..."))
            
            report_gen = ReportGenerator(self.target)
            
            #HACKER: Generate all report formats
            report_paths = report_gen.generate_all_reports()
            
            print(success("[REPORT] Reports generated:"))
            if report_paths:
                for report_type, path in report_paths.items():
                    print(info(f"[REPORT]   {report_type}: {path}"))
            
            return report_paths
            
        except Exception as e:
            print(error(f"[REPORT] Generation failed: {e}"))
            traceback.print_exc()
            return None
    
    def _print_final_summary(self):
        """
        Print final summary of entire enumeration
        
        HACKER: Show the EXECUTIVE SUMMARY - what matters most:
        - Valid credentials found
        - Exploitable vulnerabilities
        - High-value files
        - Next steps for exploitation
        """
        print("")
        print(pwned("="*80))
        print(pwned("ENUMERATION COMPLETE - FINAL SUMMARY".center(80)))
        print(pwned("="*80))
        
        #HACKER: Credential summary
        if hasattr(self.target, 'valid_creds') and self.target.valid_creds:
            print("")
            print(pwned(f"[SUMMARY] Found {len(self.target.valid_creds)} valid credential(s):"))
            for cred in self.target.valid_creds[:5]:
                # Handle both dict and tuple formats
                if isinstance(cred, dict):
                    username = cred.get('username', 'unknown')
                    password = cred.get('password', 'unknown')
                    service = cred.get('service', 'unknown')
                    print(success(f"[SUMMARY]   {username}:{password} ({service})"))
                else:
                    # Legacy tuple format (username, password)
                    username, password = cred
                    print(success(f"[SUMMARY]   {username}:{password}"))
            if len(self.target.valid_creds) > 5:
                print(info(f"[SUMMARY]   ... and {len(self.target.valid_creds) - 5} more"))
        
        #HACKER: User summary
        if hasattr(self.target, 'users') and self.target.users:
            print("")
            print(info(f"[SUMMARY] Enumerated {len(self.target.users)} users"))
        
        #HACKER: Hash summary
        if hasattr(self.target, 'hashes') and self.target.hashes:
            print("")
            print(pwned(f"[SUMMARY] Extracted {len(self.target.hashes)} password hashes"))
            
            #HACKER: Group by hash type
            hash_types = {}
            for hash_entry in self.target.hashes:
                hash_type = hash_entry.get('hash_type', 'Unknown')
                hash_types[hash_type] = hash_types.get(hash_type, 0) + 1
            
            for hash_type, count in hash_types.items():
                print(info(f"[SUMMARY]   {hash_type}: {count} hashes"))
        
        #HACKER: File summary (if files were analyzed)
        if self.results['files']:
            file_stats = self.results['files']['analysis_results']
            
            print("")
            print(info(f"[SUMMARY] File Analysis:"))
            print(info(f"[SUMMARY]   Total files: {len(self.target.all_found_files) if hasattr(self.target, 'all_found_files') else 0}"))
            
            if file_stats.get('discovered_users'):
                print(pwned(f"[SUMMARY]   Usernames in metadata: {len(file_stats['discovered_users'])}"))
            
            if file_stats.get('interesting_keywords'):
                keyword_count = sum(file_stats['interesting_keywords'].values())
                print(vuln(f"[SUMMARY]   Files with interesting keywords: {keyword_count}"))
        
        #HACKER: Quick wins
        if self.results.get('files') and self.results['files'].get('quick_wins'):
            quick_wins = self.results['files']['quick_wins']
            
            print("")
            print(pwned("[SUMMARY] QUICK WINS - Immediate Exploitation Targets:"))
            
            if quick_wins.get('keepass_databases'):
                print(pwned(f"[SUMMARY]   KeePass databases: {len(quick_wins['keepass_databases'])}"))
            
            if quick_wins.get('private_keys'):
                print(pwned(f"[SUMMARY]   Private keys: {len(quick_wins['private_keys'])}"))
            
            if quick_wins.get('password_files'):
                print(pwned(f"[SUMMARY]   Files with 'password' in name: {len(quick_wins['password_files'])}"))
            
            if quick_wins.get('files_with_secrets'):
                print(pwned(f"[SUMMARY]   Files with extracted secrets: {len(quick_wins['files_with_secrets'])}"))
        
        #HACKER: Next steps
        print("")
        print(header("="*80))
        print(header("NEXT STEPS".center(80)))
        print(header("="*80))
        
        next_steps = self._generate_next_steps()
        for i, step in enumerate(next_steps, 1):
            print(info(f"[{i}] {step}"))
        
        print("")
        print(pwned("="*80))
    
    def _generate_next_steps(self):
        """
        Generate actionable next steps based on findings
        
        HACKER: Based on what we found, what should we do next?
        This helps during exams when you need to move fast
        
        Returns:
            List of next step strings
        """
        steps = []
        
        #HACKER: If we found creds, suggest using them
        if hasattr(self.target, 'valid_creds') and self.target.valid_creds:
            steps.append("Try valid credentials on other services (SSH, RDP, WinRM)")
            steps.append("Use credentials for authenticated SMB/LDAP enumeration")
        
        #HACKER: If we found KeePass, suggest cracking
        if self.results.get('files'):
            quick_wins = self.results['files'].get('quick_wins', {})
            
            if quick_wins.get('keepass_databases'):
                db = quick_wins['keepass_databases'][0]
                steps.append(f"Crack KeePass database: keepass2john {db['path']} > hash.txt && john hash.txt")
            
            if quick_wins.get('private_keys'):
                steps.append("Try private keys for SSH access")
            
            if quick_wins.get('files_with_secrets'):
                steps.append("Review extracted secrets in .secrets.json files")
        
        #HACKER: If we found hashes, suggest cracking
        if hasattr(self.target, 'hashes') and self.target.hashes:
            steps.append("Crack extracted hashes with hashcat/john")
            
            #HACKER: Show specific hashcat commands based on hash type
            for hash_entry in self.target.hashes[:3]:
                if hash_entry.get('hashcat_mode'):
                    steps.append(f"  hashcat -m {hash_entry['hashcat_mode']} hashes.txt rockyou.txt")
                    break
        
        #HACKER: If we found users, suggest password spraying
        if hasattr(self.target, 'users') and len(self.target.users) > 10:
            steps.append("Attempt password spray with common passwords (Spring2024!, Welcome123!)")
        
        #HACKER: Generic next steps
        if not steps:
            steps.append("Review detailed reports in enumeration/ directory")
            steps.append("Check for additional services to enumerate")
            steps.append("Look for web applications to test")
        
        return steps
    
    def _parse_extensions(self):
        """Parse custom file extensions from args"""
        if self.args.spider_extensions:
            return [ext.strip() for ext in self.args.spider_extensions.split(',')]
        return None

