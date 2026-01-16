"""
Native Python SMB Implementation using Impacket
HACKER: 5-10x faster than NXC for most operations
"""

import os
import re
import json
from pathlib import Path
from impacket.smbconnection import SMBConnection, SessionError
from impacket.dcerpc.v5 import transport, samr, lsat, lsad
from impacket.dcerpc.v5.dtypes import NULL
from impacket.dcerpc.v5.rpcrt import DCERPCException
from impacket import nt_errors
from .colors import success, error, warning, info, pwned, vuln
import time
import io

class SMBScanner:
    """
    Native python SMB scanner using impacket library
    HACKER: this is 5-10x faster then NXC because 
    - No subprocess overhead (direct function calls)
    - Connenction reuse (one SMB session for multiple operations)
    - Structured data (no text parsing)
    - Paraellel Operations (can run multiple queries on same connection)

    CODING: We use impacket (same library that powers NXC internally)
    """

    def __init__(self, target):
        #CODING: Store references to target object to access IP, hostname, and save methods
        self.target = target
        self.ip = target.ip

        #Coding: Keep a single SMBConnection object and reuse it across operations.
        #this avoids repeated TCP handshakes and NTLM Authentication which can take 2-3 secounds
        #Connection reuse reduces subsequent operations to milliseconsa instead of seconds
        try:
            remote_name = getattr(target, 'hostname', '') or self.ip

            #CODING: Create connection object without authentication yet, Login is seperate.
            #This allows us to check signing and try anonymous access before credentials validation
            self.conn = SMBConnection(remote_name, self.ip, sess_port=445, timeout=10)
        except Exception as e:
            print(error(f"[SMB] Failed to create SMBConnection: {e}"))
            self.conn = None

    def _connect(self, username='', password='', domain=''):
        '''
        Connect/authenticate using provided credentials. Return True on success
        '''
        if not self.conn:
            print(error('[SMB] No SMBConnection onject available'))
            return False
        
        try:
            #HACKER: We authenticate once and reuse the sessio for all subsequent operations
            #this is critical for speed - re-authenticating for each operation kills performance

            #authenticating to SMB session
            self.conn.login(username, password, domain)

            #CODING: Update target object with discovered hostname and domain for other modules
            #HACKER: Only update if not already set (preserve CLI/XML values)
            try:
                if not self.target.hostname:
                    self.target.hostname = self.conn.getServerName()
            except Exception:
                pass
            try:
                # Only set domain if not already provided (getServerDomain returns NetBIOS name, not FQDN)
                if not self.target.domain:
                    self.target.domain = self.conn.getServerDomain()
            except Exception:
                pass
            return True
        except SessionError as e:
            err = str(e)

            #HACKER: Windows returns specific error codes that tells us exactly what went wrong:
            # - STATUS_LOGON_FAILURE: Password is wrong but user exists
            # - STATUS_NO_SUCH_USER: Username doesnt exist in the domain
            # - STATUS_ACCOUNT_DISABLED: Valid credentials but account is disabled
            # - STATUS_PASSWORD_EXPIRED: Creds valid but password needs reseting
            # We catch these codes and report these with credential spraying and enumeration

            if "STATUS_LOGON_FAILURE" in err or "STATUS_WRONG_PASSWORD" in err:
                print(error(f"[SMB] Authentication failed: {username}@{self.ip} (invalid password)"))
            elif 'STATUS_NO_SUCH_USER' in err or 'NT_STATUS_NO_SUCH_USER' in err:
                print(error(f"[SMB] Authentication failed: {username} does not exist"))
            else:
                print(error(f"[SMB] SessionError during logon: {error}"))
            return False
        except Exception as e:
            print(error(f"[SMB] Unexpected error during logon: {e}"))

    def _spider_share(self, share_name, results, max_size_mb, max_depth, extensions, is_writable=False, current_path='*', depth=0):
        """
        Recursively spider a single share

        #HACKER: This is the core recursive spider function
        it walks the directory tree depth-first and collects/download files

        args:
            share_name: Name of the share to spider
            results: Dictionary to store results
            max_size_mb: Maximum file size to download
            max_depth: Maximum recursion depth
            extensions: File extensions to download
            is_writable: Whether this share is writable
            current_path: Current directory path being explored
            depth: Current recursion depth
        """
        #CODING: Prevent infinite recursion
        if depth > max_depth:
            return
        
        #CODING: Initialize share results if first time
        if share_name not in results['shares']:
            results['shares'][share_name] = {
                'files': [],
                'directories': [],
                'writable': is_writable
            }

        try:
            #HACKER: List all files and directories in current path
            #the asterisk "*" is a wildcard meaning everything
            entries = self.conn.listPath(share_name, current_path)
        except SessionError as e:
            #HACKER: Common error - access to denied to specific directories
            #Dont fail the entire spider, just skip the directory
            error_str = str(e)
            if "STATUS_ACCESS_DENIED" not in error_str:
                print(warning(f"[SMB] Failed to list {share_name}\\{current_path}: {e}"))
            return
        except Exception as e:
            print(warning(f"[SMB] Error listing {share_name}\\{current_path}: {e}"))
            return
        
        for entry in entries:
            try:
                #CODING: Get the file name from entry
                filename = entry.get_longname()

                #HACKER: Skip special directories
                if filename in ['.', '..']:
                    continue

                #CODING: Build full path
                if current_path == "*":
                    full_path = filename
                    directory = ''  # Root of share
                else:
                    #HACKER: remove trailing * from path before joining
                    base_path = current_path.rstrip('*').rstrip('\\')
                    full_path = f"{base_path}\\{filename}" if base_path else filename
                    directory = base_path  # Store directory path

                #HACKER: check if its a dir
                is_directory = entry.is_directory()

                if is_directory:
                    #HACKER: Track directory
                    results['shares'][share_name]['directories'].append(full_path)
                    results['statistics']['total_dirs'] += 1

                    #CODING: Recurse into subdirectories
                    next_path = f"{full_path}\\*"
                    self._spider_share(
                        share_name,
                        results,
                        max_size_mb,
                        max_depth,
                        extensions,
                        is_writable,
                        next_path,
                        depth + 1,
                    )
                else:
                    #HACKER: its a file - process it
                    file_size = entry.get_filesize()

                    #CODING: Build File metadata
                    file_info = {
                        'path': full_path,
                        'size': file_size,
                        'size_mb': file_size / 1024 / 1024,
                        'share': share_name,
                        'directory': directory,  # Add directory to file_info
                        'writable': is_writable
                    }

                    results['shares'][share_name]['files'].append(file_info)
                    results['statistics']['total_files'] += 1

                    #HACKER: Store in target's file index for quick searching
                    try:
                        self.target.add_spidered_file(
                            share_name=share_name,
                            directory=directory,  # Now always defined
                            filename=filename
                        )
                    except Exception as e:
                        print(warning(f"[SMB] Failed to index file {filename}: {e}"))

                    #HACKER: Check if file is interesting (has target extension)
                    is_interesting = any(filename.lower().endswith(ext) for ext in extensions)

                    if is_interesting:
                        results['interesting_files'].append(file_info)
                        print(success(f"[SMB] Interesting file: {share_name}\\{full_path} ({file_size / 1024:.2f} KB)"))

                        #Download if is under size limit
                        if file_size <= (max_size_mb * 1024 * 1024):
                            self._download_file(share_name, full_path, file_info, results)
                        else:
                            print(warning(f"[SMB] File to large to download: {file_info['size_mb']:.2f}MB"))
            except Exception as e:
                print(warning(f"[SMB] Error processing entry in {share_name}: {e}"))
                continue

    def _download_file(self, share_name, remote_path, file_info, results):
        """
        Download a file from SMB share
        
        HACKER: Downloads are saved to enumeration/{target_ip}/spidered_files/{share}/{path/to/file}
        This preserves the original directory structure for easy navigation
        
        Args:
            share_name: Share name
            remote_path: Path to file on share (e.g., 'scripts\\deploy.ps1')
            file_info: File metadata dictionary
            results: Results dictionary to update
        """
        try:
            #HACKER: Build local path that mirrors the remote structure
            #Example: \\IT\scripts\deploy.ps1 becomes:
            #         enumeration/10.10.10.10/spidered_files/IT/scripts/deploy.ps1
            
            #CODING: Start with base spidered_files directory
            base_dir = Path(f"enumeration/{self.ip}/spidered_files/{share_name}")
            
            #HACKER: Extract directory path from remote_path
            #remote_path might be: 'scripts\\deploy.ps1' or just 'readme.txt'
            if '\\' in remote_path:
                # File is in a subdirectory
                dir_path, filename = remote_path.rsplit('\\', 1)
                local_dir = base_dir / dir_path
            else:
                # File is in root of share
                filename = remote_path
                local_dir = base_dir
            
            #CODING: Create full directory structure
            local_dir.mkdir(parents=True, exist_ok=True)
            
            #CODING: Build full local path
            local_path = local_dir / filename
            
            #HACKER: Download the file
            with open(local_path, 'wb') as f:
                #CODING: getFile() expects a callback function that writes chunks
                #We use lambda to wrap the file.write() method
                self.conn.getFile(share_name, remote_path, f.write)
            
            #CODING: Update results
            file_info['local_path'] = str(local_path)
            results['downloaded_files'].append(file_info)
            results['statistics']['downloaded_count'] += 1
            results['statistics']['downloaded_bytes'] += file_info['size']
            
            print(success(f"[SMB] Downloaded: {share_name}\\{remote_path} -> {local_path}"))
            
            #HACKER: Check for credentials in downloaded file
            self._scan_file_for_secrets(local_path, file_info)
            
        except SessionError as e:
            print(error(f"[SMB] Failed to download {share_name}\\{remote_path}: {e}"))
        except Exception as e:
            print(error(f"[SMB] Error downloading file: {e}"))
    
    def _scan_file_for_secrets(self, file_path, file_info):
        """
        Scan downloaded file for credentials and secrets
        
        HACKER: Common patterns we look for:
        - password = "..."
        - pwd = ...
        - api_key = ...
        - secret = ...
        - token = ...
        - Private key blocks (-----BEGIN RSA PRIVATE KEY-----)
        
        CODING: This is basic regex scanning - not perfect but catches 80% of secrets
        More advanced: Use tools like truffleHog, GitLeaks for ML-based detection
        
        Args:
            file_path: Path to downloaded file
            file_info: File metadata
        """
        try:
            #CODING: Only scan text files (skip binaries)
            if file_path.suffix.lower() in ['.exe', '.dll', '.bin', '.zip', '.rar', '.7z', '.pdf', '.docx']:
                return
            
            #HACKER: Read file content
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(1024 * 1024)  # Read max 1MB
            
            #HACKER: Regex patterns for common credential formats
            patterns = {
                'password': r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
                'api_key': r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
                'secret': r'(?i)(secret|secret[_-]?key)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
                'token': r'(?i)(token|access[_-]?token)\s*[=:]\s*["\']?([^\s"\']+)["\']?',
                'private_key': r'-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----',
                'connection_string': r'(?i)(server|host|datasource)\s*=.*?(password|pwd)\s*=\s*([^;]+)',
            }
            
            findings = []
            for pattern_name, pattern in patterns.items():
                matches = re.finditer(pattern, content)
                for match in matches:
                    findings.append({
                        'type': pattern_name,
                        'match': match.group(0),
                        'file': str(file_path)
                    })
            
            if findings:
                print(vuln(f"[SMB] Found {len(findings)} potential secrets in {file_path.name}!"))
                for finding in findings:
                    print(vuln(f"[SMB]   - {finding['type']}: {finding['match'][:50]}..."))
                
                #CODING: Save findings to separate file
                findings_file = file_path.parent / f"{file_path.name}.secrets.json"
                with open(findings_file, 'w') as f:
                    json.dump(findings, f, indent=2)
                
        except Exception as e:
            #HACKER: Silent fail - don't let secret scanning break the spider
            pass
    
    def _save_spider_results(self, results):
        """
        Save spider results to JSON and generate readable reports
        
        Args:
            results: Spider results dictionary
        """
        try:
            #CODING: Save full JSON results
            results_file = Path(f"enumeration/{self.ip}/smb_spider_results.json")
            with open(results_file, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            
            print(success(f"[SMB] Spider results saved: {results_file}"))
            
            #HACKER: Generate human-readable report
            report_file = Path(f"enumeration/{self.ip}/smb_spider_report.txt")
            with open(report_file, 'w') as f:
                f.write("="*80 + "\n")
                f.write("SMB SHARE SPIDER REPORT\n")
                f.write("="*80 + "\n\n")
                
                f.write(f"Target: {self.ip}\n")
                f.write(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
                
                f.write("STATISTICS:\n")
                stats = results['statistics']
                f.write(f"  - Total Files: {stats['total_files']}\n")
                f.write(f"  - Total Directories: {stats['total_dirs']}\n")
                f.write(f"  - Downloaded Files: {stats['downloaded_count']}\n")
                f.write(f"  - Downloaded Size: {stats['downloaded_bytes'] / 1024 / 1024:.2f} MB\n")
                f.write(f"  - Interesting Files: {len(results['interesting_files'])}\n\n")
                
                f.write("="*80 + "\n")
                f.write("SHARES DISCOVERED:\n")
                f.write("="*80 + "\n\n")
                
                for share_name, share_data in results['shares'].items():
                    f.write(f"\n[{share_name}] {'(WRITABLE)' if share_data['writable'] else '(READABLE)'}\n")
                    f.write(f"  Files: {len(share_data['files'])}\n")
                    f.write(f"  Directories: {len(share_data['directories'])}\n")
                
                if results['interesting_files']:
                    f.write("\n" + "="*80 + "\n")
                    f.write("INTERESTING FILES:\n")
                    f.write("="*80 + "\n\n")
                    
                    for file_info in results['interesting_files']:
                        f.write(f"\n{file_info['share']}\\{file_info['path']}\n")
                        f.write(f"  Size: {file_info['size_mb']:.2f} MB\n")
                        if 'local_path' in file_info:
                            f.write(f"  Downloaded: {file_info['local_path']}\n")
                
                if results['downloaded_files']:
                    f.write("\n" + "="*80 + "\n")
                    f.write("DOWNLOADED FILES:\n")
                    f.write("="*80 + "\n\n")
                    
                    for file_info in results['downloaded_files']:
                        f.write(f"{file_info['local_path']}\n")
            
            print(success(f"[SMB] Spider report saved: {report_file}"))
            
            #HACKER: Save file list for grep/analysis
            if results['interesting_files']:
                file_list = Path(f"enumeration/{self.ip}/smb_interesting_files.txt")
                with open(file_list, 'w') as f:
                    for file_info in results['interesting_files']:
                        f.write(f"{file_info['share']}\\{file_info['path']}\n")
                print(success(f"[SMB] Interesting files list: {file_list}"))
            
        except Exception as e:
            print(error(f"[SMB] Failed to save spider results: {e}"))


    def check_signing(self):
        """
        Detect whether SMB signing is required/enforced and whether NULL session is possible
        """
        if not self.conn:
            print(error(f"[SMB] No connection available for signing check"))
            return
        
        print(info(f"[SMB] Checking signing status...."))

        #HACKER: SMB signing prevents relay attacks, If Disabled we can intercept authentication attempts
        # authentication attempts and fowards them to other systems using tools like ntlmrelayx.py.
        # to gain unauthorized access to other systems in the network

        try:
            signing_required = self.conn.isSigningRequired()

            #store signing status in target object for other modules to check 
            #this helps coordicate attack strategies across different enumeration modules
            if signing_required:
                print(info("[SMB] Signing REQUIRED on target"))
            else:
                #HACKER: This is a vulnerbility! report this
                print(vuln(f"[SMB] SMB signing DISABLED -> SMB relay possible!"))
        except Exception as e:
            print(warning(f"[SMB] Failed to determine signing status: {e}"))
            self.target.smb_signing = None

        #HACKER: NULL Sessions (anonymous login) are a classic Window misconfiguration.
        #If successful, we can enumerate users, shares, and policies without credentials
        #This is information Disclosure and should be reported as a finding

        #CODING: Try anonymous probe seperately to avoid interfering with main authentication connection
        try:
            anon_conn = SMBConnection(self.target.hostname or self.ip, self.ip, sess_port=445, timeout=10)
            try:
                #CODING: Empty username and password for NULL session attempt
                anon_conn.login("", "")
            except Exception:
                #CODING: Login may raise but connection might still allow share listing
                pass
            try:
                shares = anon_conn.listShares()
                if shares:
                    print(warning("[SMB] NULL/Guest session succeed (Information Disclosure)"))
                anon_conn.close()
            except Exception:
                anon_conn.close()
        except Exception:
            pass

    def validate_credentials(self, username, password, domain=""):
        """
        Validate provided credentials. On success, save them via target.add_valid_cred
        returns True on valid creds
        """
        #CODING: Track timing to measure performance and ensure we meet the <0.5 sec goal
        start = time.time()
        ok = self._connect(username, password, domain)
        elapsed = time.time() - start

        if ok:
            print(success(f"[SMB] Valid Credential: {username}:{password} ({elapsed:.2f}s)"))

            #CODING: Stored validated credentials in target object for use by other modules
            #this allows LDAP, RPC, and other modules to reuse known-good credentials
            try:
                self.target.add_value_cred(username, password, 'smb')
            except Exception:
                pass
            return True
        else:
            print(error(f"[SMB] Invalid credentials for {username} (took {elapsed:.2f}s)"))
            return False
        
    def list_shares(self):
        """
        Enumerate shares, test read and best-effort write (create/delete small files).
        Save results to target
        """
        if not self.conn:
            print(error(f"[SMB] No Authentication connection; cannot list shares"))
            return []
        
        #HACKER: Shares enumeration reveals
        # - ADMIN$ and C$ presense indicates admin rights (can access full file system)
        # - IPC$ allows RPC operations for user/group enumeration
        # - Custom shares may contain sensitive information, scripts, or credentials
        # - Share permission often differ from file system permissions (misconfiguration)

        try:
            raw_shares = self.conn.listShares()
        except SessionError as e:
            print(error(f"[SMB] Failed to list shares: {e}"))
            return []
        except Exception as e:
            print(error(f"[SMB] Unexpected error listing shares: {e}"))
            return []
        
        shares_report = []
        for s in raw_shares:
            #CODING: Graceful parsing handles different impacket versions and returns structures
            #some versions return dicts, others return structs with different key names
            try:
                # CODING: Try to access as dictionary first
                if hasattr(s, '__getitem__'):
                    name = s['shi1_netname']
                else:
                    # CODING: Access as object attribute
                    name = s.shi1_netname

                #CODING: Convert bytes to string if necessary - impacket often returns bytes
                if isinstance(name, bytes):
                    name = name.decode('utf-8', errors="ignore")
                elif not isinstance(name, str):
                    name = str(name)

            except Exception:
                #CODING: Fallback for different attribute names
                try:
                    if hasattr(s, '__getitem__'):
                        name = s['NetName']
                    else:
                        name = s.NetName
                    if isinstance(name, bytes):
                        name = name.decode('utf-8', errors='ignore')
                except Exception:
                    name = "Unknown"
            
            try:
                # CODING: Try to access comment as dictionary first
                if hasattr(s, '__getitem__'):
                    comment = s['shi1_remark']
                else:
                    # CODING: Access as object attribute
                    comment = s.shi1_remark
                
                #CODING: Convert bytes to string if necessary - impacket often returns bytes
                if isinstance(comment, bytes):
                    comment = comment.decode('utf-8', errors='ignore')
                elif not isinstance(comment, str):
                    comment = str(comment)
                    
            except Exception:
                #CODING: Fallback for different attribute names
                try:
                    if hasattr(s, '__getitem__'):
                        comment = s['Comment']
                    else:
                        comment = s.Comment
                    if isinstance(comment, bytes):
                        comment = comment.decode('utf-8', errors='ignore')
                except Exception:
                    comment = ''

            #CODING: Strip NULL bytes and whitespace that Windows sometimes includes in strings
            if isinstance(name, str):
                name = name.strip('\x00').strip()
            if isinstance(comment, str):
                comment = comment.strip('\x00').strip()

            can_read = False
            can_write = False

            #HACKER: Testing actual read/write access is more reliable than checking ACLs
            #many admins grant broad permissions but rely on filesystem ACLs underneath.
            #Testing reveals the effective permissions we have, not just what's declared

            #CODING: listPath is cheap operation - just list directories, doesnt transfer data
            try:
                self.conn.listPath(name, '*')
                can_read = True
            except Exception:
                can_read = False

            #HACKER: Write Testing is critical - Writable shares are often used for:
            # - storing malicious executables for privilege escalation
            # - Creating scheduled tasks via ADMIN$ share
            # - Planting backdoors in startup folders
            # - Modifying scripts that run with higher privileges

            #CODING: Best-Effort write test - create tiny files then immediately delete
            #some shares allow create but not delete, so we catch that gracefully
            tmp_name = f"temp_{int(time.time())}.txt"
            try:
                bio = io.BytesIO(b"test")
                bio.seek(0)  # CODING: Ensure we're at the start of the buffer
                self.conn.putFile(name, tmp_name, bio.read)
                can_write = True
                try:
                    #CODING: Clean up test file to avoid leaving artifacts
                    self.conn.deleteFile(name, tmp_name)
                except Exception as e:
                    #CODING: File created but couldn't delete - still counts as writable
                    pass
            except SessionError as e:
                # CODING: Check for specific access denied errors
                err_str = str(e)
                if "STATUS_ACCESS_DENIED" in err_str or "STATUS_MEDIA_WRITE_PROTECTED" in err_str:
                    can_write = False
                else:
                    # CODING: Other errors might not be permission-related
                    can_write = False
            except Exception as e:
                can_write = False

            shares_report.append({
                'name': name,
                'comment': comment,
                'read': can_read,
                'write': can_write
            })

            r = f"[{name}] comment='{comment}' read={'YES' if can_read else 'NO'} write={'YES' if can_write else 'NO'}"
            print(info(f"[SMB] Share: {r}"))

        #CODING: Save raw report to loot directory for post-processing and reporting
        try:
            self.target.save_loot(str(shares_report), "smb_shares.txt")
        except Exception:
            pass

        return shares_report
    
    def spider_shares(self, max_file_size_mb=10, max_depth=5, download_extensions=None):
        """
        Spider all accessible SMB shares and dpwnload interesting files

        HACKER: SMB share spidering is critical findings
        - Credentials in scripts (.ps1, .bat, .sh, .conf)
        - Configuration files with passwords (.xml, .config, .ini)
        - SSH keys (.pem, .ppk, id_rsa)
        - Database connection strings
        - source code with hardcoded secrets
        - Sensitive documents (.docx, .xlsx with macros)

        #CODING: Priority order:
        1. Writable shares (highest value, can plant backdoors)
        2. READABLE: shares with interesting files
        3. Skip ADMIN$, C$, IPC$

        Args:
            max_file_size_mb: Max file size to download (default 10mb)
            max_depth: Max directory recursion depth (default 5)
            download_extenstions: List of files to download (None = default list)

        returns:
            Dictionary with spider results and downloaded files

        """
        if not self.conn:
            print(error(f"[SMB] No authenticated connection for spidering"))
            return {}
        
        #HACKER: Default interesting file extensions
        #these commonly contain credentials or useful information
        if download_extensions is None:
            download_extensions = [
                '.txt', '.conf', '.config', '.xml', '.ini', '.yaml', '.yml',
                '.ps1', '.bat', '.cmd', '.sh', '.py', '.pl', '.rb',
                '.key', '.pem', '.ppk', '.pub', 'id_rsa', 'id_dsa', 
                '.sql', '.kdbx', '.log', '.bak', '.old', '.pdf'
            ]

        print(info(f"[SMB] Starting share spider (max size: {max_file_size_mb}MB, max depth: {max_depth})"))

        #HACKER: Get share list with permissions
        shares = self.list_shares()

        #CODING: Prioritize shares: Writeable first, then readable
        writeable_shares = [s for s in shares if s["write"]]
        readable_shares = [s for s in shares if s['read'] and not s['write']]

        #HACKER: skip default administrative shares (nosiey and rarely useful)
        skip_shares = ["ADMIN$", "C$", "IPC$", "PRINT$"]

        spider_results = {
            'shares': {},
            'downloaded_files': [],
            'interesting_files': [],
            'statistics': {
                'total_files': 0,
                'total_dirs': 0,
                'downloaded_count': 0,
                'downloaded_bytes': 0
            }
        }

        #HACKER: Spider writeable shares FIRST (highest value)
        print(success(f"[SMB] Found {len(writeable_shares)} Writeable shares (priority targets)"))
        for share in writeable_shares:
            if share['name'] in skip_shares:
                continue
            print(info(f"[SMB] Spidering WRITABLE share: {share['name']}"))
            self._spider_share(
                share['name'],
                spider_results,
                max_file_size_mb,
                max_depth,
                download_extensions,
                is_writable=True
            )

        #HACKER: Then spider readable shares
        print(info(f"[SMB] Found {len(readable_shares)} READABLE shares"))
        for share in readable_shares:
            if share['name'] in skip_shares:
                continue
            print(info(f"[SMB] Spidering READABLE share: {share['name']}"))
            self._spider_share(
                share['name'],
                spider_results,
                max_file_size_mb,
                max_depth,
                download_extensions,
                is_writable=False
            )

        #HACKER: save spider results
        self._save_spider_results(spider_results)

        #HACKER: print summary
        stats = spider_results['statistics']
        print(success(f"[SMB] Spider complete:"))
        print(info(f"[SMB]   - Files found: {stats['total_files']}"))
        print(info(f"[SMB]   - Directories: {stats['total_dirs']}"))
        print(info(f"[SMB]   - Downloaded: {stats['downloaded_count']} files ({stats['downloaded_bytes'] / 1024 / 1024:.2f} MB)"))
        print(info(f"[SMB]   - Interesting files: {len(spider_results['interesting_files'])}"))
        
        return spider_results


        
    def enumerate_users_samr(self, username='', password='', domain=''):
        """
        Enumerate domain users via SAMR RPC over SMB
        """
        #HACKER: SAMR (Security Account Manager Remote) is an RPC service that runs
        #over the SMB protocol. We connect to the SMB port 445, authenticate, then 
        #open the special named pipe '\samr' to send RPC commands.
        #We can think of it like:
        # - SMB is the highway port (port 445)
        # - Named pipes are lanes on that highway (\samr, \lsarpc, \winreg)
        # - RPC commands are the cars driving on those lanes
        #This is different from LDAP which uses its own port (389/636)
        #SAMR piggybacks on SMB, which is why it worked on standalone servers
        #that arn't domain controllers

        users = []
        try:
            #CODING: Create RPC transport OVER exsisting SMB connection
            #The filename=r'\samr' tells it which named pipe to use
            #This reuses our authenticated SMB session - no re-auth required
            rpctransport = transport.SMBTransport(
                self.ip,
                filename=r'\samr', #<-- this is an SMB named pipe path
                smb_connection=self.conn # <-- Reuse exsisting SMB Session
            )

            #CODING: optionally override credentials for this specific RPC call
            if username or password or domain:
                rpctransport.set_credentials(username, password, domain)
        
        except Exception:
            #CODING: Fallback - create a new SMB Connection just for SAMR
            #this happens if connection reuse fails or conn object is None
            try:
                rpctransport = transport.SMBTransport(self.ip, filename=r'\samr')
                if username or password or domain:
                    rpctransport.set_credentials(username, password, domain)
            except Exception as e:
                print(error(f"[SMB] Failed to create SAMR transport: {e}"))
                return users
            
        #HACKER: DCE/RPC is the microsoft RPC protocol used by windows services.
        #We bind ti the SAMR service UUID to tell windows "we want to call SAMR functions"
        #each RPC service has a unique UUID - SAMR, LSA, DRSUAPI, SVCCTL, etc.
        try:
            dce = rpctransport.get_dce_rpc()
            dce.connect()#<--- This opens the \samr named pipe over SMB
            dce.bind(samr.MSRPC_UUID_SAMR) #<-- "Hello SAMR service, we want to talk"
        except DCERPCException as e:
            print(error(f"[SMB] SAMR RPC bind/connect failed: {e}"))
            return users
        except Exception as e:
            print(error(f"[SMB] Failed to establish DCE/RPC for SAMR: {e}"))
            return users
        
        #CODING: Now we can call SAMR functions through the SMB connection
        try:
            #HACKER: SAMR enumeration hierarchy:
            #1. Connect to SAM database (like opening a database connection)
            #2. List domains in SAM (usually "Builtin" + Machine/Domain name)
            #3. Open each domain (get a handle to work with it)
            #4. Enumerate users in that domain
            #5. Clean up handles when done

            #HACKER: Connect to the SAM (Security Account Manager) database on the remote system
            #The SAM is like the "user database" in Windows - it stores all local accounts
            #On a DC, it also stores domain accounts. Think of it as querying /etc/passwd on Linux
            resp = samr.hSamrConnect(dce)
            server_handle = resp["ServerHandle"]

            #CODING: Enumerate all domains managed by this SAM server
            #Usually returns "Builtin" (local system accounts) and the actual domain/machine name
            #Example: ["FLUFFY", "Builtin"] where FLUFFY is the domain name
            resp = samr.hSamrEnumerateDomainsInSamServer(dce, server_handle)
            domain_list = []
            
            #HACKER: Impacket library versions handle responses differently
            #Some return Python dicts, others return custom objects with .fields attribute
            #This defensive coding ensures compatibility across impacket versions
            #LESSON: Always handle multiple data access patterns when working with evolving libraries
            try:
                #CODING: Try dictionary-style access first (newer impacket versions)
                #The .get() method safely returns None if key doesn't exist (prevents KeyError)
                if hasattr(resp, 'get'):
                    domains = resp.get('Buffer', {}).get('Buffer', [])
                else:
                    #CODING: Fallback to direct dictionary access (older impacket versions)
                    #This will raise KeyError if structure is different - caught by outer try/except
                    domains = resp['Buffer']['Buffer']
                
                #HACKER: Now we have a list of domain objects, each representing a SAM domain
                #We need to extract the actual domain NAME (string) from each object
                #The structure is: domains = [<domain1_obj>, <domain2_obj>]
                #Each domain object has a 'Name' field containing the domain name
                for item in domains:
                    #CODING: Try multiple access patterns for maximum compatibility
                    #Pattern 1: Object with 'Name' attribute accessible via dict-style
                    if hasattr(item, 'Name'):
                        domain_name = item['Name']
                    #Pattern 2: Standard Python dictionary
                    elif isinstance(item, dict) and 'Name' in item:
                        domain_name = item['Name']
                    else:
                        #CODING: If we can't extract Name, skip this domain
                        continue
                    
                    #HACKER: Domain names might be stored as simple strings or as RPC_UNICODE_STRING objects
                    #RPC_UNICODE_STRING is impacket's way of handling Windows Unicode strings
                    #We need to extract the actual string value from whatever format we receive
                    #LESSON: Windows APIs often return complex structures, not simple strings
                    if isinstance(domain_name, dict) and 'Buffer' in domain_name:
                        #CODING: Name is a dict with a 'Buffer' key containing the actual string
                        domain_list.append(domain_name['Buffer'])
                    elif hasattr(domain_name, 'Buffer'):
                        #CODING: Name is an object with a Buffer attribute
                        domain_list.append(domain_name.Buffer)
                    else:
                        #CODING: Name is already a string (dictionary-style access auto-converts)
                        #This is the most common case with modern impacket
                        domain_list.append(str(domain_name))
                        
            except Exception as e:
                #HACKER: If parsing fails, don't crash - just log and continue
                #We might still be able to enumerate using the target domain from Nmap
                print(warning(f"[SMB] Failed to parse domain list: {e}"))

            #HACKER: Fallback strategy - if SAMR didn't return domains, use what we know
            #We might have gotten the domain name from SMB negotiation or Nmap XML
            #LESSON: Always have a backup plan - use all available intelligence
            if not domain_list and getattr(self.target, 'domain', None):
                domain_list = [self.target.domain]
                print(info(f"[SMB] Using target domain: {self.target.domain}"))

            #HACKER: Now iterate through each domain and enumerate ALL users
            #In AD environments, you'll typically see 2 domains: "Builtin" and the actual domain
            #"Builtin" contains default Windows accounts (Administrator, Guest)
            #The actual domain (e.g., "FLUFFY") contains all domain user accounts
            #LESSON: Check both - sometimes service accounts are in Builtin!
            for dom_name in domain_list:
                try:
                    print(info(f"[SMB] Enumerating users in domain: {dom_name}"))
                    
                    #HACKER: Windows doesn't actually identify domains by name internally
                    #It uses SIDs (Security Identifiers) - globally unique identifiers
                    #SID format: S-1-5-21-<domain_specific>-<domain_specific>-<domain_specific>
                    #Example: S-1-5-21-497550768-2797716248-2627064577 for FLUFFY domain
                    #The last number in a full SID is the RID (Relative ID) identifying the specific object
                    #LESSON: Names can change, SIDs are permanent - always work with SIDs in Windows
                    resp = samr.hSamrLookupDomainInSamServer(dce, server_handle, dom_name)
                    domain_sid = resp['DomainId']
                    
                    #HACKER: Opening a domain handle is like getting permission to access that domain
                    #We use MAXIMUM_ALLOWED which says "give me the highest access level I'm allowed"
                    #If we were Domain Admin, we'd get full access. As normal user, we get read-only
                    #This is better than requesting specific permissions that might be denied
                    #CODING: samr.MAXIMUM_ALLOWED is a constant (0x02000000) defined in the SAMR protocol
                    #It's the same value Windows internally uses for "maximum allowed access"
                    resp = samr.hSamrOpenDomain(dce, server_handle, samr.MAXIMUM_ALLOWED, domain_sid)
                    domain_handle = resp['DomainHandle']
                    
                    #HACKER: User enumeration is critical for every pentest engagement
                    #With a list of valid usernames, we can:
                    # 1. Password spray (try 1 password against all users)
                    # 2. Targeted phishing (knowing real names helps social engineering)
                    # 3. Kerberoasting (request TGS tickets for service accounts)
                    # 4. ASREPRoasting (exploit users without Kerberos pre-auth)
                    #This is why user enumeration is often the FIRST thing we do on an AD assessment
                    
                    #CODING: enumerationContext tracks our position in the results
                    #Think of it like a bookmark - if there are 1000 users, Windows returns them
                    #in batches (e.g., 100 at a time). We use enumerationContext to say
                    #"I've seen entries 0-99, give me 100-199 next"
                    enumerationContext = 0
                    
                    #HACKER: Windows uses "cursor-based pagination" for large result sets
                    #Imagine you're reading a book with a bookmark (enumerationContext)
                    #Each call returns a page of results and updates your bookmark
                    #LESSON: This prevents memory exhaustion on DCs with 10,000+ users
                    
                    #CODING: We loop until Windows tells us "no more entries"
                    #The ErrorCode in the response indicates: 0x105 = more results, 0x0 = done
                    while True:
                        try:
                            #HACKER: This is the actual API call that queries user accounts
                            #It's equivalent to running "net user /domain" on Windows
                            #But we're doing it programmatically via RPC over SMB
                            resp = samr.hSamrEnumerateUsersInDomain(
                                dce, 
                                domain_handle,
                                enumerationContext=enumerationContext
                            )
                            
                            #CODING: Extract response metadata
                            #enumerationContext is our updated "bookmark" for the next iteration
                            #error_code tells us if there are more results waiting
                            enumerationContext = resp['EnumerationContext']
                            error_code = resp['ErrorCode']
                            
                            #HACKER: The response structure is: resp['Buffer']['Buffer'] = [user1, user2, ...]
                            #Each user object contains: {'RelativeId': <RID>, 'Name': <username>}
                            #RID = Relative Identifier (last part of SID, e.g., 500 = Administrator)
                            #Name = Username (e.g., "j.fleischman")
                            #LESSON: We care about Names for auth attacks, RIDs for privilege analysis
                            buffer_entries = resp['Buffer']['Buffer'] if resp['Buffer'] else []
                            
                            if not buffer_entries:
                                #CODING: Empty buffer = no results in this batch
                                #This shouldn't happen (error_code should indicate completion first)
                                #But we check defensively to avoid infinite loops
                                break
                                
                            for entry in buffer_entries:
                                #HACKER: This is the KEY lesson from debugging this code!
                                #Impacket structures (like SAMPR_RID_ENUMERATION) look like dicts but aren't
                                #They're custom classes that OVERRIDE the __getitem__ method
                                #When you access entry['Name'], it:
                                # 1. Looks up 'Name' in entry.fields dictionary
                                # 2. Gets the RPC_UNICODE_STRING object
                                # 3. Automatically converts it to a Python string!
                                #This is MUCH simpler than trying to call .getData() or access .fields['Data']
                                
                                #CODING: Simply use dictionary-style access - impacket does the heavy lifting
                                #entry['Name'] internally calls the object's __getitem__ method which
                                #handles all the Windows Unicode (UTF-16LE) decoding for us
                                #LESSON: When working with libraries, try the simplest approach first!
                                try:
                                    username = entry['Name']  # Magic! Returns clean Python string
                                except Exception as e:
                                    #CODING: If extraction fails for ANY reason, skip and continue
                                    #Don't let one bad entry stop us from getting other valid usernames
                                    print(warning(f"[SMB] Failed to extract Name: {e}"))
                                    continue
                                
                                #HACKER: Computer accounts in AD end with "$" (e.g., "DC01$", "WORKSTATION1$")
                                #These are machine accounts, not human users. We skip them because:
                                # 1. Their passwords are 128 random characters (can't crack)
                                # 2. You can't authenticate as them interactively
                                # 3. They clutter our username lists
                                #However, they CAN be useful for Kerberoasting if they have SPNs!
                                #LESSON: For basic user enum, skip $. For advanced attacks, keep them.
                                if username and not username.endswith('$') and username not in users:
                                    users.append(username)
                                    print(success(f"[SMB] Found user: {username}"))
                                    
                                    #CODING: Store discovered user in our Target object
                                    #This makes the username available to OTHER attack modules
                                    #e.g., SSH module can try these usernames, HTTP module can try them, etc.
                                    #LESSON: Share intelligence between modules - one enum feeds all attacks
                                    #HACKER: Use add_enumerated_user() to keep CLI users at front of list
                                    try:
                                        self.target.add_enumerated_user(username)
                                    except Exception:
                                        #CODING: Silently ignore errors when storing users
                                        #The target object might have limits or validation rules
                                        #We don't want user storage issues to stop enumeration
                                        pass
                            
                            #HACKER: Windows NTSTATUS codes tell us what happened with the API call
                            #STATUS_MORE_ENTRIES (0x105 / 261 decimal) = "I have more results, call again"
                            #STATUS_SUCCESS (0x0) = "Done, no more entries"
                            #STATUS_ACCESS_DENIED (0xC0000022) = "You don't have permission"
                            #LESSON: Always check return codes - they tell you if/why something failed
                            
                            #CODING: Compare error_code with the constant from impacket's nt_errors module
                            #nt_errors.STATUS_MORE_ENTRIES = 261 (0x105)
                            #If we get this code, loop again with updated enumerationContext
                            #Any other code (especially 0x0 = success/done) means exit loop
                            if error_code != nt_errors.STATUS_MORE_ENTRIES:
                                #HACKER: We're done! Either got all users or hit an error
                                #Most common: error_code = 0 meaning success (all users retrieved)
                                break
                                    
                        except DCERPCException as e:
                            #HACKER: DCERPCException = something went wrong at the RPC protocol level
                            #Common causes:
                            # - Access Denied: We don't have permission to enumerate
                            # - Pipe Broken: Connection lost during enumeration
                            # - Invalid Handle: Our domain_handle became invalid
                            #LESSON: Always catch protocol-specific exceptions separately
                            error_msg = str(e).lower()
                            if 'access_denied' in error_msg:
                                print(warning(f"[SMB] Access denied enumerating domain {dom_name}"))
                            break  # Stop trying this domain, move to next one
                            
                        except Exception as e:
                            #HACKER: Catch-all for ANY other error we didn't anticipate
                            #This prevents one weird error from crashing the entire script
                            #LESSON: Defensive programming - always have a safety net
                            print(warning(f"[SMB] Unexpected error in SAMR loop: {e}"))
                            import traceback
                            traceback.print_exc()  # Print full error for debugging
                            break  # Exit loop for this domain
                    
                    #CODING: Close domain handle to free server resources
                    try:
                        samr.hSamrCloseHandle(dce, domain_handle)
                    except Exception:
                        pass

                except Exception as e:        
                    print(warning(f"[SMB] Failed to enumerate domain {dom_name}: {e}"))
                    continue

            #HACKER: Time to save our hard-earned intel to disk!
            #This file becomes your username wordlist for password spraying
            #Format: One username per line (perfect for tools like hydra, nxc, etc.)
            #LESSON: Always save enumeration results - you might need them hours later
            
            #CODING: Save discovered users to loot directory for reporting
            #We use "\n".join() to convert the list to a multi-line string
            try:
                #CODING: Extra safety - filter to ensure only strings are saved
                clean_users = [str(u) for u in users if u and isinstance(u, str)]
                
                if clean_users:
                    self.target.save_loot("\n".join(clean_users), "smb_users.txt")
                else:
                    print(warning("[SMB] No valid usernames to save"))
            except Exception as e:
                print(warning(f"[SMB] Failed to save users: {e}"))

        except Exception as e:
            print(error(f"[SMB] SAMR Enumeration error: {e}"))
        finally:
            #CODING: Always disconect RPC to free server resources
            try:
                dce.disconnect()
            except Exception:
                pass
        return users

