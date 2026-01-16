"""
Native Python LDAP Implementation using ldap3
HACKER: LDAP is the heart of active directory - all objects are stored here
"""

from Modules.colors import error, success, info, vuln, warning, pwned
from ldap3 import Server, Connection, ALL, NTLM, SIMPLE, ALL_ATTRIBUTES, SUBTREE
from ldap3.core.exceptions import LDAPBindError, LDAPException
import time
import traceback
import json

class LDAPScanner:
    """
    Native Pyhton LDAP Scanner using ldap3 library
    HACKER: LDAP reveals the entire AD structure:
    - All users, groups, computers, OUs
    - Group Memberships and nested groups
    - User permissions and ACLs
    - Service Principal Names (SPNs) for Kerberoasting
    - AdminCount=1 Users (protected high-value targets)
    - Password Policies and account settings

    CODING: ldap3 is a pure python library (no external dependencies)
    Much faster than ldap search subprocess calls
    
    """

    def __init__(self, target):
        """
        Initialize LDAP scanner with target object
        """
        #CODING: Store target reference for IP, domain and saving results
        self.target = target
        self.ip = target.ip
        self.domain = getattr(target, 'domain', '')

        #HACKER: LDAP needs a base DN (Distinguished Name) to search from
        #Example: DC=fluffy,DC=htb (derived from domain fluffy.htb)
        self.base_dn = self._domain_to_dn(self.domain) if self.domain else ""

        #CODING: keep a single LDAP connection onject for reuse
        self.conn = None
        self.server = None

        #HACKER: Track if we have valid credentials for authenticated queries
        self.authenticated = False

        print(info(f"[LDAP] Initialized for {self.ip}"))
        if self.base_dn:
            print(info(f"[LDAP] Base DN: {self.base_dn}"))

    def _domain_to_dn(self, domain):
        '''
        Convert domain name to LDAP Distinguished Name
        Example: fluffy.htb -> DC=fluffy,DC=htb
        
        HACKER: Every LDAP query needs a base DN to start searching from
        CODING: Split domain by dots and join with "DC=" prefix
        '''
        if not domain:
            return ''
        domain_parts = domain.split('.')
        return ','.join([f'DC={part}' for part in domain_parts])
    
    def _safe_extract(self, entry, attribute, is_list=False):
        """
        Safely extract LDAP attributes and handle empty values properly
        
        HACKER: LDAP attributes can be missing, empty lists, or single values
        This function prevents "[]" strings from appearing in our JSON output
        
        CODING: Returns empty string for missing/empty values, not "[]"
        
        Args:
            entry: LDAP entry object
            attribute: Attribute name to extract
            is_list: If True, return list. If False, return single value or empty string
        
        Returns:
            Extracted value (string, list, or empty string)
        """
        # CODING: Check if attribute exists on the entry object
        if not hasattr(entry, attribute):
            return [] if is_list else ''
        
        # CODING: Get the raw value from the entry
        value = getattr(entry, attribute)
        
        # HACKER: Handle empty or None values
        if value is None or value == []:
            return [] if is_list else ''
        
        # CODING: If it's a list attribute (like memberOf, servicePrincipalName)
        if is_list:
            # HACKER: Convert each item to string and filter out empty values
            return [str(item) for item in value if item]
        else:
            # HACKER: Single value - just convert to string
            return str(value) if value else ''
    
    def _connect(self, username='', password='', domain='', use_ssl=False):
        """
        Establish LDAP connection with provided credentials
        Return True on successful bind, False otherwise
        
        HACKER: LDAP has three authentication methods:
        1. Anonymous bind (empty username/password) - often disabled in production
        2. Simple bind (username:password in plaintext - ONLY safe over LDAPS!)
        3. NTLM bind (Windows integrated auth - works over LDAP and LDAPS)
        
        CODING: This method tries to authenticate and returns True/False
        On success, self.conn contains active connection for future queries
        """
        try:
            # CODING: Determine port based on SSL preference
            # 389 = LDAP (plaintext), 636 = LDAPS (encrypted with TLS)
            port = 636 if use_ssl else 389

            # HACKER: use_ssl=True enforces encryption to protect credentials in transit
            # In real engagements, ALWAYS prefer LDAPS (636) to prevent credential sniffing
            # BUT some admins only configure LDAP (389) with STARTTLS
            # CODING: get_info=ALL retrieves server metadata (domain, schema, naming contexts)
            self.server = Server(
                self.ip,
                port=port,
                use_ssl=use_ssl,
                get_info=ALL  # CODING: Fetches domain controller information
            )

            # HACKER: Determine authentication method based on provided credentials
            if username and password:
                # CODING: If a domain is provided, use NTLM auth (Windows native authentication)
                # NTLM FORMAT: DOMAIN\username (e.g., FLUFFY\j.fleischman)
                if domain:
                    user_dn = f"{domain}\\{username}"
                    auth_type = NTLM
                    print(info(f"[LDAP] Attempting NTLM bind as {user_dn}"))
                else:
                    # HACKER: Simple bind requires full Distinguished Name (DN) or UserPrincipalName (UPN)
                    # DN Example: CN=john,CN=Users,DC=fluffy,DC=htb
                    # UPN Example: john@fluffy.htb (email-style format)
                    if "@" not in username and self.base_dn:
                        # CODING: Try to construct DN if we have base_dn - most domains use CN=Users container
                        user_dn = f"CN={username},CN=Users,{self.base_dn}"
                    else:
                        user_dn = username
                    auth_type = SIMPLE
                    print(info(f"[LDAP] Attempting Simple bind as {user_dn}"))

                self.conn = Connection(
                    self.server,
                    user=user_dn,
                    password=password,
                    authentication=auth_type,
                    auto_bind=True,  # CODING: auto_bind=True connects immediately and raises exception on failure
                    auto_referrals=False  # HACKER: Disable referrals to avoid hostname resolution issues
                )
            else:
                # HACKER: Anonymous bind (no credentials)
                # Rarely allowed on modern AD, but worth trying for reconnaissance
                # CODING: Some admins misconfigure LDAP to allow anonymous queries
                print(info(f"[LDAP] Attempting anonymous bind"))
                self.conn = Connection(
                    self.server,
                    auto_bind=True,
                    auto_referrals=False  # HACKER: Disable referrals to avoid hostname resolution issues
                ) 
            
            # CODING: Check if bind was successful by checking the bound property
            if self.conn.bound:
                self.authenticated = True

                # HACKER: Extract domain info from server response
                # The server returns useful metadata we can use for future queries
                if self.server.info and not self.base_dn:
                    # CODING: Try to get default naming context (base DN)
                    # This is the root of the directory tree (e.g., DC=fluffy,DC=htb)
                    naming_context = self.server.info.naming_contexts
                    if naming_context:
                        self.base_dn = naming_context[0]
                        print(success(f"[LDAP] Discovered base DN: {self.base_dn}"))

                return True
            else:
                return False
        
        except LDAPBindError as e:
            # HACKER: Bind errors indicate invalid credentials, locked accounts, or disabled users
            # CODING: Common errors: INVALID_CREDENTIALS, ACCOUNT_LOCKED, ACCOUNT_DISABLED
            print(warning(f"[LDAP] Bind failed: {e}"))
            return False
        except Exception as e:
            print(error(f"[LDAP] Connection error: {e}"))
            return False
        
    def _check_admin_groups(self, group_list):
        """
        Check if user is member of administrative groups

        HACKER: Key admin groups to look for:
        - Domain Admins (full domain control - God mode)
        - Enterprise Admins (full forest control - Multi-domain God mode)
        - Administrators (built-in local admin on ALL machines)
        - Backup Operators (can backup/restore files -- Privilege escalation vector)
        - Server Operators (can control services -- Remote Code Execution vector)
        - Print Operators (add printer drivers - RCE via malicious driver exploit)
        - Account Operators (can create/modify users - Persistence vector)
        - DNS Admins (can load DLLs on DC - RCE as SYSTEM!)
        
        CODING: Returns list of admin group names user belongs to
        """

        #CODING: Define privileged groups (case-Insensitive)
        privileged_group = [
            'domain admins',
            'enterprise admins',
            'administrators',
            'schema admins',
            'backup operators',
            'account operators',
            'server operators',
            'print operators',
            'group policy creator owners',
            'dnsadmins',
        ]

        admins_group = []

        for group_dn in group_list:
            #CODING: Extract CN from DN 
            #Example: CN=Domain Admins,CN=Users,DC=domain,DC=com -> Domain Admins
            group_name = group_dn.split(",")[0].replace('CN=', '').lower()

            #HACKER: Check against known privileged groups
            if any(priv in group_name for priv in privileged_group):
                admins_group.append(group_name)

            #HACKER: Also check for custom admin groups (naming convention)
            elif 'admin' in group_name:
                admins_group.append(group_name)
        
        return admins_group


    def search_by_query(self, query_name, search_value=None):
        """
        Execute a predefined search query by name
        HACKER: This is a generic search function that uses predefined LDAP filters
        Makes it easier to run complex searches without remembering LDAP filter syntax

        CODING: Usage examples
        - search_by_query('kerberoastable_users') --> Find all Kerberoastable accounts
        - search_by_query('admin_users') --> Find all Admins
        - search_by_query('users_by_name', 'john*') --> Search users by wildcard name
        
        Returns: List of result entries or empty list
        """
        # HACKER: Define common attack-focused LDAP queries
        # CODING: LDAP filters use syntax: (attribute=value), & for AND, | for OR
        PREDEFINED_QUERIES = {
            # HACKER: Kerberoastable users - accounts with SPNs that can be AS-REP roasted
            'kerberoastable_users': {
                'filter': '(&(objectClass=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))',
                'attributes': ['sAMAccountName', 'servicePrincipalName', 'memberOf'],
                'description': 'Users with SPNs (Kerberoastable)'
            },
            
            # HACKER: AS-REP Roastable users - accounts with "Do not require Kerberos preauthentication"
            'asrep_roastable': {
                'filter': '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))',
                'attributes': ['sAMAccountName', 'userAccountControl', 'memberOf'],
                'description': 'Users vulnerable to AS-REP roasting'
            },
            
            # HACKER: Admin users - members of privileged groups
            'admin_users': {
                'filter': '(&(objectClass=user)(|(memberOf=CN=Domain Admins,CN=Users,{base_dn})(memberOf=CN=Enterprise Admins,CN=Users,{base_dn})(memberOf=CN=Administrators,CN=Builtin,{base_dn})))',
                'attributes': ['sAMAccountName', 'memberOf', 'lastLogon'],
                'description': 'Users in admin groups'
            },
            
            # HACKER: Computers - useful for finding delegation issues or lateral movement targets
            'all_computers': {
                'filter': '(objectClass=computer)',
                'attributes': ['dNSHostName', 'operatingSystem', 'lastLogonTimestamp'],
                'description': 'All computer objects'
            },
            
            # HACKER: Groups - enumerate all security groups
            'all_groups': {
                'filter': '(objectClass=group)',
                'attributes': ['cn', 'member', 'description'],
                'description': 'All groups'
            },
            
            # HACKER: Custom user search by name
            'users_by_name': {
                'filter': '(&(objectClass=user)(sAMAccountName={search_value}))',
                'attributes': ALL_ATTRIBUTES,
                'description': 'Search users by sAMAccountName'
            }
        }
        
        # CODING: Check if the requested query exists
        if query_name not in PREDEFINED_QUERIES:
            print(error(f"[LDAP] Unknown query: {query_name}"))
            print(info(f"[LDAP] Available queries: {', '.join(PREDEFINED_QUERIES.keys())}"))
            return []
        
        query = PREDEFINED_QUERIES[query_name]
        
        # HACKER: Some queries need dynamic values (like searching for specific username)
        # CODING: Replace placeholders in the filter with actual values
        ldap_filter = query['filter']
        if '{search_value}' in ldap_filter and search_value:
            ldap_filter = ldap_filter.replace('{search_value}', search_value)
        if '{base_dn}' in ldap_filter:
            ldap_filter = ldap_filter.replace('{base_dn}', self.base_dn)
        
        print(info(f"[LDAP] Running query: {query['description']}"))
        print(info(f"[LDAP] Filter: {ldap_filter}"))
        
        try:
            # HACKER: Ensure we're connected before searching
            if not self.conn or not self.conn.bound:
                print(error("[LDAP] Not connected! Call _connect() first"))
                return []
            
            # CODING: Execute the LDAP search
            # search_scope=SUBTREE means search entire tree under base_dn
            self.conn.search(
                search_base=self.base_dn,
                search_filter=ldap_filter,
                search_scope=SUBTREE,
                attributes=query['attributes']
            )
            
            # HACKER: Check if we got results
            if not self.conn.entries:
                print(warning(f"[LDAP] No results found for query: {query_name}"))
                return []
            
            print(success(f"[LDAP] Found {len(self.conn.entries)} results"))
            
            # CODING: Return the entries as a list
            # conn.entries contains Entry objects with all attributes
            return self.conn.entries
            
        except LDAPException as e:
            print(error(f"[LDAP] Search failed: {str(e)}"))
            traceback.print_exc()
            return []

        
    def validate_credentials(self, username, password, domain=''):
        """
        Validate provided credentials against LDAP
        Save valid credentials to target object

        HACKER: LDAP credential validation is faster then SMB
        Use this to quickly validate credentials before expensive operations
        """
        start = time.time()

        # CODING: Try LDAPS first (Secure), fallback to LDAP
        success_bind = self._connect(username, password, domain, use_ssl=True)
        if not success_bind:
            # HACKER: LDAPS may not be configured, try plain LDAP
            success_bind = self._connect(username, password, domain, use_ssl=False)

        elapsed = time.time() - start
        
        if success_bind:
            print(success(f"[LDAP] Valid credentials: {username}:{password} ({elapsed:.2f}s)"))

            # CODING: Save valid cred to target for later use
            self.target.add_valid_cred(username, password, "ldap")

            return True
        else:
            # HACKER: Authentication failed - invalid credentials
            print(error(f"[LDAP] Invalid credentials: {username}:{password}"))
            return False
    
    def enumerate_user(self, username):
        """
        Get detailed information about a specific user
        
        HACKER: For each user we want to know:
        - Group memberships (especially admin groups)
        - User Account Control flags (disabled, password never expires, etc.)
        - AdminCount (=1 means protected admin)
        - ServicePrincipalNames (Kerberoasting targets)
        - Outbound object control (what can this user modify?)
        - When password last set (old passwords = weak passwords)
        
        CODING: We use a dictionary of search queries to make it easy to add new searches
        This modular approach lets us quickly add searches for computers, groups, etc.
        """
        if not self.conn or not self.authenticated:
            print(warning("[LDAP] Not authenticated - cannot enumerate user"))
            return None
        
        #HACKER: Define common LDAP search queries as reusable templates
        #This dictionary makes it easy to add new search types without rewriting code
        #CODING: Each entry has: filter template, description, and attributes to retrieve
        SEARCH_QUERIES = {
            'user_by_sam': {
                'filter': '(&(objectClass=user)(sAMAccountName={}))',
                'description': 'Search by sAMAccountName (DOMAIN\\username format)',
                'attributes': [
                    'sAMAccountName',           #HACKER: Windows login name (jdoe)
                    'userPrincipalName',        #HACKER: Email-style name (jdoe@domain.com)
                    'distinguishedName',        #HACKER: Full LDAP path
                    'displayName',              #HACKER: Friendly display name
                    'description',              #HACKER: Often contains sensitive info (passwords!)
                    'memberOf',                 #HACKER: Direct group memberships
                    'adminCount',               #HACKER: =1 means admin protection enabled
                    'userAccountControl',       #HACKER: Bit flags for account status
                    'pwdLastSet',               #HACKER: When password was last changed
                    'lastLogon',                #HACKER: Last authentication timestamp
                    'servicePrincipalName',     #HACKER: SPNs = Kerberoastable!
                    'mail',                     #HACKER: Email address
                    'title',                    #HACKER: Job title
                    'department',               #HACKER: Organizational info
                    'manager',                  #HACKER: Reports to (for org chart)
                    'whenCreated',              #HACKER: Account creation date
                    'objectSid',                #HACKER: Unique security identifier
                ]
            },
            'user_by_upn': {
                'filter': '(&(objectClass=user)(userPrincipalName={}))',
                'description': 'Search by userPrincipalName (email format)',
                'attributes': 'ALL'  #CODING: Can specify 'ALL' or list specific attrs
            },
            'user_by_dn': {
                'filter': '(distinguishedName={})',
                'description': 'Search by full Distinguished Name',
                'attributes': 'ALL'
            },
            'computer_by_name': {
                'filter': '(&(objectClass=computer)(cn={}))',
                'description': 'Search for computer objects',
                'attributes': [
                    'cn',
                    'dNSHostName',
                    'operatingSystem',
                    'operatingSystemVersion',
                    'lastLogon',
                    'servicePrincipalName',
                    'userAccountControl',
                ]
            },
            'group_by_name': {
                'filter': '(&(objectClass=group)(cn={}))',
                'description': 'Search for group objects',
                'attributes': [
                    'cn',
                    'distinguishedName',
                    'member',
                    'memberOf',
                    'description',
                    'adminCount',
                ]
            },
            'kerberoastable_users': {
                'filter': '(&(objectClass=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))',
                'description': 'Find all Kerberoastable users (has SPN, account enabled)',
                'attributes': [
                    'sAMAccountName',
                    'servicePrincipalName',
                    'memberOf',
                    'pwdLastSet',
                ]
            },
            'asreproastable_users': {
                'filter': '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))',
                'description': 'Find ASREPRoastable users (no Kerberos pre-auth required)',
                'attributes': [
                    'sAMAccountName',
                    'userPrincipalName',
                    'memberOf',
                ]
            },
            'admin_users': {
                'filter': '(&(objectClass=user)(adminCount=1))',
                'description': 'Find all users with AdminCount=1 (protected admins)',
                'attributes': [
                    'sAMAccountName',
                    'memberOf',
                    'lastLogon',
                ]
            },
            'password_not_required': {
                'filter': '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=32))',
                'description': 'Users with PASSWD_NOTREQD flag (no password required!)',
                'attributes': [
                    'sAMAccountName',
                    'userPrincipalName',
                    'description',
                ]
            },
            'password_never_expires': {
                'filter': '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))',
                'description': 'Users with DONT_EXPIRE_PASSWORD flag',
                'attributes': [
                    'sAMAccountName',
                    'pwdLastSet',
                    'memberOf',
                ]
            },
        }

        try:
            #CODING: try multiple search strategies tp find the user
            #We check sAMAccountName First (most common), then UPN
            search_strategies = ['user_by_sam', 'user_by_upn']

            entry = None
            used_query = None

            for strategy in search_strategies:
                query_config = SEARCH_QUERIES[strategy]
                search_filter = query_config['filter'].format(username)

                print(info(f"[LDAP] Trying: {query_config['description']}"))
                print(info(f"[LDAP] Filter: {search_filter}"))

                #CODING" determine attributes to retrieve
                if query_config['attributes'] == 'ALL':
                    attrs = ALL_ATTRIBUTES
                else:
                    attrs = query_config['attributes']

                #CODING: Execute LDAP search
                self.conn.search(
                    search_base=self.base_dn,
                    search_filter=search_filter,
                    search_scope=SUBTREE,
                    attributes=attrs
                )

                #HACKER: check if we found the user
                if self.conn.entries:
                    entry = self.conn.entries[0]
                    used_query = strategy
                    print(success(f"[LDAP] User found using {strategy}"))
                    break
            if not entry:
                print(warning(f"[LDAP] User not found: {username}"))
                return None
            
            # HACKER: Extract critical attributes into a clean dictionary
            # This makes it easier to save as JSON or process programmatically
            # CODING: Use _safe_extract to prevent "[]" strings in output
            user_info = {
                'dn': str(entry.entry_dn),
                'sam_account_name': self._safe_extract(entry, 'sAMAccountName'),
                'user_principal_name': self._safe_extract(entry, 'userPrincipalName'),
                'display_name': self._safe_extract(entry, 'displayName'),
                'description': self._safe_extract(entry, 'description'),
                'mail': self._safe_extract(entry, 'mail'),
                'title': self._safe_extract(entry, 'title'),
                'department': self._safe_extract(entry, 'department'),
                # HACKER: memberOf is a list of group DNs
                'member_of': self._safe_extract(entry, 'memberOf', is_list=True),
                'admin_count': self._safe_extract(entry, 'adminCount'),
                'user_account_control': self._safe_extract(entry, 'userAccountControl'),
                'password_last_set': self._safe_extract(entry, 'pwdLastSet'),
                'last_logon': self._safe_extract(entry, 'lastLogon'),
                'when_created': self._safe_extract(entry, 'whenCreated'),
                # HACKER: servicePrincipalName is a list of SPNs (Kerberoastable!)
                'spn': self._safe_extract(entry, 'servicePrincipalName', is_list=True),
                'object_sid': self._safe_extract(entry, 'objectSid'),
            }

            # HACKER: Perform security analysis on the user
            print(success(f"[LDAP] Found user: {user_info['sam_account_name']}"))

            # CODING: Check for privileged group memberships
            admin_groups = self._check_admin_groups(user_info['member_of'])
            if admin_groups:
                print(pwned(f"[LDAP] User is in ADMIN groups: {', '.join(admin_groups)}"))
                user_info['is_admin'] = True
                user_info['admin_groups'] = admin_groups
            else:
                user_info['is_admin'] = False

            # HACKER: Check AdminCount flag (indicates protected admin account)
            if user_info['admin_count'] == '1':
                print(pwned(f"[LDAP] AdminCount=1 - This is a PROTECTED ADMIN account!"))

            # HACKER: Check for SPNs (Kerberoasting attack surface)
            if user_info['spn']:
                print(vuln(f"[LDAP] User has SPNs -- KERBEROASTABLE!"))
                print(info(f"[LDAP] SPNs: {', '.join(user_info['spn'])}"))

            return user_info
        
        except Exception as e:
            print(error(f"[LDAP] User enumeration failed: {e}"))
            traceback.print_exc()
            return None
    
    def enumerate_users(self, include_computers=True):
        """
        Enumerate ALL domain users via LDAP
        
        HACKER: This gets a list of ALL users in the domain
        - Useful for understanding the user base
        - Provides usernames for password spraying
        - Can identify naming conventions
        - Finds active vs disabled accounts
        
        CODING: We query for all user objects and extract key attributes
        This is more comprehensive than SMB SAMR enumeration
        
        Args:
            include_computers (bool): If True, include computer accounts (machine accounts)
        
        Returns:
            list: List of user dictionaries with basic info
        """
        if not self.conn or not self.authenticated:
            print(warning("[LDAP] Not authenticated - cannot enumerate users"))
            return []
        
        try:
            #HACKER: Search for all user objects
            #LDAP filter breakdown:
            # (objectClass=user) = all user objects
            # (!(objectClass=computer)) = exclude computer accounts (if include_computers=False)
            if include_computers:
                ldap_filter = '(objectClass=user)'
            else:
                ldap_filter = '(&(objectClass=user)(!(objectClass=computer)))'
            
            #HACKER: Attributes we want for each user
            attributes = [
                'sAMAccountName',           # Windows username
                'userPrincipalName',        # Email-style name
                'displayName',              # Full name
                'description',              # Often has passwords!
                'memberOf',                 # Group memberships
                'userAccountControl',       # Account flags
                'adminCount',               # Admin protection flag
                'servicePrincipalName',     # SPNs (Kerberoastable)
                'pwdLastSet',               # Password age
                'lastLogon',                # Activity indicator
                'objectClass'               # To distinguish users from computers
            ]
            
            print(info(f"[LDAP] Searching for all domain users..."))
            print(info(f"[LDAP] Filter: {ldap_filter}"))
            
            #CODING: Execute the search
            self.conn.search(
                search_base=self.base_dn,
                search_filter=ldap_filter,
                search_scope='SUBTREE',
                attributes=attributes
            )
            
            if not self.conn.entries:
                print(warning("[LDAP] No users found"))
                return []
            
            users = []
            admin_count = 0
            spn_count = 0
            computer_count = 0
            
            print(success(f"[LDAP] Found {len(self.conn.entries)} user objects"))
            
            #HACKER: Process each user entry
            for entry in self.conn.entries:
                sam_name = self._safe_extract(entry, 'sAMAccountName')
                
                if not sam_name:
                    continue
                
                #CODING: Check if this is a computer account
                obj_classes = self._safe_extract(entry, 'objectClass', is_list=True)
                is_computer = 'computer' in [str(c).lower() for c in obj_classes]
                
                #CODING: Build user info dictionary
                user_info = {
                    'sam_account_name': sam_name,
                    'user_principal_name': self._safe_extract(entry, 'userPrincipalName'),
                    'display_name': self._safe_extract(entry, 'displayName'),
                    'description': self._safe_extract(entry, 'description'),
                    'member_of': self._safe_extract(entry, 'memberOf', is_list=True),
                    'admin_count': self._safe_extract(entry, 'adminCount'),
                    'user_account_control': self._safe_extract(entry, 'userAccountControl'),
                    'spn': self._safe_extract(entry, 'servicePrincipalName', is_list=True),
                    'password_last_set': self._safe_extract(entry, 'pwdLastSet'),
                    'last_logon': self._safe_extract(entry, 'lastLogon'),
                    'is_computer': is_computer
                }
                
                #HACKER: Print each user as we find them (including computer accounts)
                if is_computer:
                    print(info(f"[LDAP]   [MACHINE] {sam_name}"))
                    computer_count += 1
                else:
                    print(success(f"[LDAP]   [USER] {sam_name}"))
                
                #HACKER: Track interesting attributes
                if user_info['admin_count'] == '1':
                    admin_count += 1
                    print(pwned(f"[LDAP]     └─ AdminCount=1 (Protected Admin!)"))
                if user_info['spn']:
                    spn_count += 1
                    print(vuln(f"[LDAP]     └─ Has SPN (Kerberoastable!)"))
                if user_info['description']:
                    print(info(f"[LDAP]     └─ Description: {user_info['description']}"))
                
                #CODING: Add to target's user list (for password spraying) if not already there
                # Only add regular users, not computer accounts
                if not is_computer:
                    try:
                        # Check if user already exists in target's user list
                        if sam_name not in self.target.users:
                            self.target.add_enumerated_user(sam_name)
                    except Exception:
                        pass
                
                users.append(user_info)
            
            #HACKER: Print summary of what we found
            print(success(f"\n[LDAP] Enumerated {len(users)} total domain objects"))
            if computer_count > 0:
                print(info(f"[LDAP]   └─ {computer_count} computer accounts (machines)"))
            regular_users = len(users) - computer_count
            if regular_users > 0:
                print(success(f"[LDAP]   └─ {regular_users} user accounts"))
            if admin_count > 0:
                print(pwned(f"[LDAP]   └─ {admin_count} users with AdminCount=1 (protected admins)"))
            if spn_count > 0:
                print(vuln(f"[LDAP]   └─ {spn_count} users with SPNs (Kerberoastable!)"))
            
            #CODING: Save results to loot
            try:
                import json
                users_json = json.dumps(users, indent=2, default=str)
                self.target.save_loot(users_json, 'ldap_all_users.json')
                print(info(f"[LDAP] Saved user list to ldap_all_users.json"))
            except Exception as e:
                print(warning(f"[LDAP] Failed to save users: {e}"))
            
            return users
            
        except Exception as e:
            print(error(f"[LDAP] User enumeration failed: {e}"))
            traceback.print_exc()
            return []
        
    def find_kerberoastable_accounts(self):
        """
        Find all accounts in domain with SPNs (Kerberoastable accounts)

        HACKER: This replicates what Impacket-GetUserSPNs does
        Service accounts (like ca_svc, ldap_svc, etc) have SPNs set
        We can request TGS tickets for these SPNs and crack them offline

        SPNs are like service tags in user accounts:
        - HTTP/webserver.domain.com == IIS web service
        - MSSQL/dbserver.domain.com == SQL Server
        - LDAP/dc.domain.com == Domain controller LDAP

        CODING: This method searches for ALL users, not just authenticated
        Returns list of Kerberoastable accounts along with there SPNs
        
        """
        if not self.conn or not self.authenticated:
            print(warning(f"[LDAP] Not authenticated -- Cannot search for kerberoastable users"))
            return []
        
        print(info(f"[LDAP] Searching for Kerberoastable users (accounts with SPNs)..."))

        try:
            #HACKER: LDAP Filter breakdown:
            # - objectClass=user: Only user accounts (not computers)
            # - servicePrincipalName=*: Has at least one SPN
            # - !(userAccountControl:1.2.840.113556.1.4.803:=2): Account is NOT disabled
            #   The number 2 is the ACCOUNTDISABLE bit in userAccountControl
            #   1.2.840.113556.1.4.803 is the OID for bitwise AND matching rule
            search_filter = '(&(objectClass=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
            
            #CODING: Execute LDAP search for all users with SPNs
            self.conn.search(
                search_base=self.base_dn,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=[
                    'sAMAccountName',
                    'servicePrincipalName',
                    'memberOf',
                    'pwdLastSet',
                    'lastLogon'
                ],
                paged_size = 1000 # HACKER: Pagination for large domains (1000 results per page)
            )

            #HACKER: check if we found any kerberoastable accounts
            if not self.conn.entries:
                print(warning(f"[LDAP] No Kerberoastable accounts found"))
                return []
            
            Kerberoastable_users = []

            print(success(f"[LDAP] Found {len(self.conn.entries)} Kerberoastable accounts"))
            print(vuln(f"[LDAP] These accounts can be kerberoasted (request TGS and crack offline)"))

            #CODING: Extract and display each kerberoastable user
            for entry in self.conn.entries:
                #HACKER: Extract user details using out safe_extract helper
                username = self._safe_extract(entry, 'sAMAccountName')
                spns = self._safe_extract(entry, 'servicePrincipalName', is_list=True)
                groups = self._safe_extract(entry, "memberOf", is_list=True)
                pwd_last_set = self._safe_extract(entry, 'pwdLastSet')

                #HACKER:build user info dict for easy processing
                user_data = {
                    'username': username,
                    'spns': spns,
                    'groups': groups,
                    'pwd_last_set': pwd_last_set
                }

                Kerberoastable_users.append(user_data)

                #HACKER: Display format similar to impacket-GetUserSPNs
                print(vuln(f"  ServicePrincipalName: {spns[0] if spns else 'N/A'}"))
                print(info(f"    Name: {username}"))

                #CODING: Show group membership (check for admin groups)
                if groups:
                    #HACKER: Extract first group CN for clean display
                    # Example: "CN=Service Accounts,CN=Users,DC=fluffy,DC=htb" -> "Service Accounts"
                    first_group = groups[0].split(',')[0].replace('CN=', '')
                    print(info(f"    MemberOf: {first_group}"))

                    #HACKER: Check if user is in admin groups (CRITICAL FINDING!)
                    admin_groups = self._check_admin_groups(groups)
                    if admin_groups:
                        print(pwned(f"    [!] ADMIN USER in groups: {', '.join(admin_groups)}"))
                
                print(info(f"    PasswordLastSet: {pwd_last_set}"))

                #HACKER: Show all SPNs if user has multiple
                #Some service accounts have dozens of SPNs
                if len(spns) > 1:
                    print(info(f"    Additional SPNs:"))
                    for spn in spns[1:]:
                        print(info(f"    - {spn}"))
                
                print('') #blank like between users for readability

            #CODING: save results to loot directory in multiple formats
            try:
                #HACKER: save in multiple different formats for different use cases
                #1. Simple username list (for password spraying, etc)
                usernames = [u['username'] for u in Kerberoastable_users]
                self.target.save_loot('\n'.join(usernames), 'Kerberoastable_users.txt')

                #2: Detailed JSON (for reporting and further analysis)
                json_data = json.dumps(Kerberoastable_users, indent=2)
                self.target.save_loot(json_data, "ldap_kerberoastable_details.json")

                #3: SPN list (for manual Kerberoasting with impacket)
                #format: SPN (username) - one per line
                spn_list = []
                for user in Kerberoastable_users:
                    for spn in user['spns']:
                        spn_list.append(f"{spn} ({user['username']})")
                self.target.save_loot('\n'.join(spn_list), "ldap_spns.txt")

                print(success(f"[LDAP] Saved Kerberoastable users to loot directory"))
                print(info(f"[LDAP] Files Created:"))
                print(info(f"  - ldap_kerberoastable_users.txt (username only)"))
                print(info(f"  - ldap_kerberoastable_details.json (full_details)"))
                print(info(f"  - ldap_spns.txt (spns with usernames)"))
            
            except Exception as e:
                print(warning(f"[LDAP] Failed to save results: {e}"))
            
            return Kerberoastable_users




        except Exception as e:
            print(error(f"[LDAP] Kerberoast enumeration failed: {e}"))
            traceback.print_exc()
            return []