import socket
import os
import json
import xml.etree.ElementTree as ET # Standard library for parsing XML files (like nmaps xml output)
from .colors import success, error, warning, info, pwned, vuln, header, Colors
import json
from collections import defaultdict

class Target:
    """
    The Target class serves as a "container" for everything we know about a specific IP.
    INstead of having loose variables flying around in this script, we bundle them togather
    """
    def __init__(self, ip):
        #CODING: 'self' referse to the specific instance of the object being created
        self.ip = ip
        #HACKER: We use the {} instead of Lists [] for users and passwords.
        #if we where to load wordlist with 1000 'admin' entries, a List [] keeps all 1000
        #A set automatically removes duplicates, keeping only one, this saves time and energy

        #Initialize the hostname of the "Target", as this will help future libraries with there function
        self.hostname = {}

        #Initialize the domain of the "Target"
        self.domain = ''

        #Initialize with 'anonymous' because we always want to check for low hanging fruits
        # Using a list to maintain order - user-supplied values will be inserted at the front
        self.users = ["anonymous", "guest"]
        self._user_set = set(self.users)  # Internal set for fast duplicate checking

        #Initialize with an empty string "" to check for NULL Sessions (blank passwords)
        # Using a list to maintain order - user-supplied values will be inserted at the front
        self.passwords = [""]
        self._password_set = set(self.passwords)  # Internal set for fast duplicate checking

        #This list will hold dictionaries of open ports and services found by nmap xml file
        self.services = []

        #This list will hold the valid credentials - credentials that actually work and there associated service
        self.valid_creds = []

        #Stores captured hashes/loot in memory
        self.loot = []

        #Specifc storage for hash dictionaries
        self.hashes = []

        #Store SMB Signing Status (Crucial for Relaying attacks), None=Unknown, False = Disabled (Vulnerable), 
        # True = Enabled (Secure)
        self.smb_signing = None

        #Store spidered shares filenames and associated share and directories
        self.spidered_files = {}

        #Store found files off target machine
        self.all_found_files = {} # {file_path: metadata}

        #organize files by extension
        self.files_by_extension = defaultdict(list) #{'.pdf: [files]}

        #organize files by keywords
        self.files_by_keywords = defaultdict(list)  #['password': [files]]

    
    def add_user(self, user_source):
        """
        Add username(s) to the target's user list
        
        HACKER: Username lists are critical for authentication attacks
        Sources:
        1. CLI arguments (-u username or -u users.txt)
        2. SAMR enumeration (SMB)
        3. LDAP queries
        4. RID cycling
        
        CODING: Priority handling:
        - CLI users go to FRONT of list (highest priority)
        - Enumerated users go to BACK (discovered users)
        - Prevent duplicates
        """
        if not user_source:
            return
        
        #CODING: Check if it's a file or a single string
        if os.path.isfile(user_source):
            #HACKER: Load from file (one username per line)
            with open(user_source, 'r') as f:
                new_users = [line.strip() for line in f if line.strip()]
                
                #CODING: Add to FRONT of list (CLI priority)
                for user in reversed(new_users):  # Reverse to maintain file order
                    if user not in self.users:
                        self.users.insert(0, user)  # Insert at front
                        print(info(f"Added priority user: {user}"))
        else:
            #HACKER: Single username from CLI
            if user_source not in self.users:
                self.users.insert(0, user_source)  # Insert at front
                print(info(f"Added priority user: {user_source}"))
    
    def add_enumerated_user(self, username):
        """
        Add username from enumeration (SAMR, LDAP, etc.)
        These are lower priority than CLI-provided users
        
        HACKER: Discovered users go to the BACK of the list
        CLI users stay at the FRONT for priority testing
        """
        if username and username not in self.users:
            self.users.append(username)  # Append to end (lower priority)
            print(info(f"Added discovered user: {username}"))

    def add_password(self, pass_input):
        """
        Same logic as add_user, but for the password set
        User-supplied values are added to the FRONT of the list for priority testing
        """
        if os.path.isfile(pass_input):
            self._load_file_to_set(pass_input, self.passwords, self._password_set, prepend=True)
        else:
            # Single password - add to front if not duplicate
            clean_pass = pass_input.strip()
            if clean_pass not in self._password_set:
                self.passwords.insert(0, clean_pass)  # Insert at the beginning
                self._password_set.add(clean_pass)
                print(info(f"Added priority password"))

    def _load_file_to_set(self, filepath, target_list, target_set, prepend=False):
        """
        Internal helper function to read a file line by line.
        The (_) underscore at the start of the name signals to other programmers that
        "this is for internal user only, dont call this from the main script"
        
        Args:
            filepath: Path to the wordlist file
            target_list: The list to add items to (self.users or self.passwords)
            target_set: The set for duplicate checking
            prepend: If True, add items to the front (priority). If False, add to the end.
        """
        try:
            #CODING: 'error="ignore"' prevents the script from crashing if the 
            #worlist has weird non-printable characters
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines_to_add = []
                for line in f:
                    clean_line = line.strip()
                    #only add if the line isnt empty and not a duplicate
                    if clean_line and clean_line not in target_set:
                        lines_to_add.append(clean_line)
                        target_set.add(clean_line)
                
                # Add all items at once
                if prepend:
                    # Insert at the beginning (reverse order to maintain file order)
                    for item in reversed(lines_to_add):
                        target_list.insert(0, item)
                    print(info(f"Loaded {len(lines_to_add)} priority items from {filepath}"))
                else:
                    # Append to the end
                    target_list.extend(lines_to_add)
                    print(info(f"Loaded {len(lines_to_add)} items from {filepath}"))

        except Exception as e:
            print(error(f"Error reading the file {filepath}: {e}"))

    def add_valid_cred(self, username, password, service="unknown"):
        """
        stores working credentials
        """
        cred = {'username': username, "password": password, "service": service}

        #HACKER: only print and store if we havnt found this cred before
        # we dont want to be spammed if our script accidently loops over the same success
        if cred not in self.valid_creds:
            self.valid_creds.append(cred)
            print(pwned(f"Added valid creds for {username}:{password} on {service}"))

    def add_hash(self, hash_value, hash_type, hashcat_mode, description=""):
        """
        Stores a hash with its metadata for easy cracking later
        Entry Format:
        {"hash_type": "...",
         "hashcat_mode": "...",
         "hash": "...",
         "description: "..."}
        """
        # building the dictionary object
        hash_entry = {
            "hash_type": hash_type,
            "hashcat_mode": hashcat_mode,
            "hash": hash_value,
            "description": description
        }

        #add to memory
        self.hashes.append(hash_entry)

        #Save to disk
        self._save_hash_to_disk(hash_entry)

    def add_spidered_file(self, share_name, directory, filename):
        """
        Add a spidered file to the target's file index
        
        HACKER: Simple structure for quick lookups:
        - target.spidered_files['IT']['scripts'] = ['deploy.ps1', 'backup.bat']
        - target.spidered_files['SYSVOL'][''] = ['startup.bat']  # Root of share
        
        Args:
            share_name: SMB share name (e.g., 'IT', 'SYSVOL')
            directory: Directory path within share (e.g., 'scripts\\deploy' or '' for root)
            filename: Filename (e.g., 'deploy.ps1')
        """
        #CODING: Initialize share if first time seeing it
        if share_name not in self.spidered_files:
            self.spidered_files[share_name] = {}
        
        #CODING: Initialize directory if first time seeing it
        if directory not in self.spidered_files[share_name]:
            self.spidered_files[share_name][directory] = []
        
        #HACKER: Add filename to the list
        self.spidered_files[share_name][directory].append(filename)



    def _save_hash_to_disk(self, hash_entry):
        """
        Helper to write hashes to the enumeration folder
        """
        base_dir = "enumeration"
        target_dir = os.path.join(base_dir, self.ip)
        #checking if target_dir already exists
        if not os.path.exists(target_dir):
            try:
                os.makedirs(target_dir)
            except OSError:
                pass
        
        #1: Save the Raw hash (Ready for hashcat)
        #we create a filename based on the type, E.G., "Hashes_TGS-REP.txt"
        safe_type = hash_entry['hash_type'].replace(" ", "-").upper()
        raw_filename = f"hashes_{safe_type}.txt"
        raw_path = os.path.join(target_dir, raw_filename)

        try:
            with open(raw_path, "a") as f:
                f.write(hash_entry['hash'] + "\n")
            print(info(f"Raw Hash saved to: {raw_path}"))
        except Exception as e:
            print(error(f"Error saving raw hash: {e}"))

        #2: Save full metadata (JSON Log), this keeps our "Mode" info safe so we
        # dont loose it
        json_path = os.path.join(target_dir, "loot_log.json")
        try:
            with open(json_path, "a") as f:
                #We use json.dump to turn the dict into a string safely
                f.write(json.dumps(hash_entry) + "\n")
        except Exception as e:
            print(error(f"Error saving Loot file: {e}"))

    #--- Generic Loot Management
    def save_loot(self, data, filename="loot.txt"):
        """
        Saves Generic text data (Notes, Configs, etc)

        HACKER: Organize findings by target IP for easy reporting
        Each scan create files such as:
        - enumeration/10.129.232.88/smb_shares.txt
        - enumeration/10.129.232.88/ldap_users.json

        CODING: Use the 'w' mode to overwrite, not 'a' mode which appends 
        this prevents duplicate data from repreated scans
        """
        base_dir = "enumeration"
        target_dir = os.path.join(base_dir, self.ip)

        if not os.path.exists(target_dir):
            os.makedirs(target_dir, exist_ok=True)

        self.loot.append((filename, data))

        full_path = os.path.join(target_dir, filename)
        try:
            with open(full_path, "w") as f:
                f.write(data + "\n")
            print(success(f"Loot saved to: {full_path}"))
        except Exception as e:
            print(error(f"Error writing to file {full_path}: {e}"))

    def summary(self):
        """
        Prints a pretty report of what we know so far of the target
        """
        print(header(f"\n{'='*60}"))
        print(header(f"TARGET SUMMARY: {self.ip}"))
        print(header(f"{'='*60}"))
        print(info(f"Hostname: {self.hostname}"))
        print(info(f"Domain: {self.domain}"))
        print(info(f"Users to test: {len(self.users)} | Passwords to test: {len(self.passwords)}"))
        #List comprehension: Quick way to extract just the port numbers for display
        print(info(f"Open Ports: {[s['port'] for s in self.services]}"))
        print(header(f"{'='*60}\n"))

# --- HELPER FUNCTIONS (Outside of the "Target" Class)

def _parse_service_element(host_element):
    """
    Extract service info from single Host XML block
    """
    found_services = []

    #Locate the <ports> tag inside the current <host>
    ports = host_element.find('ports')

    if ports is not None:
        #iterate through every <port> tag found
        for port_el in ports.findall('port'):
            state_el = port_el.find('state')

            #HACKER: we only care if the state is 'open'
            #'filtered' or 'closed' ports are useless for this script
            if state_el is not None and state_el.get('state') == 'open':

                #extract data using the .get() to read the XML attributes (e.g., <port portid="80">)
                port_id = int(port_el.get('portid'))
                protocol = port_el.get('protocol')
                service_el = port_el.find('service')

                #initialize Defaults so they exist even if the service is None
                name = "unknown"
                product = ""
                leaked_hostname = None
                leaked_domain = None



                #if nmap didnt identify the service name, default to "unknown"
                if service_el is not None:
                    name = service_el.get("name", 'unknown')
                    product = service_el.get("product", "")

                    # we also want to grab the 'hostname' attribute (common in LDAP/RDP)
                    #XML Example: <service ... hostname="DC01"
                    leaked_hostname = service_el.get("hostname")

                    #We want to parse "extrainfo" to find the domain
                    #XML Example: extrainfo=Domain: dc01.racoon.local0., Site: Default...
                    extra_info = service_el.get("extrainfo", "")

                    if "Domain:" in extra_info:
                        try:
                            #split: "Domain: racoon.local., Site: Default..."
                            temp = extra_info.split("Domain:")[1]
                            candidate = temp.split(",")[0].strip().rstrip('.')

                            #sanitize: check if the domain ends in a digit
                            if candidate and candidate[-1].isdigit():
                                candidate = candidate[:-1]

                            #final clean up
                            leaked_domain = candidate.rstrip('.')
                        except IndexError:
                            pass

                found_services.append({
                    'port': port_id,
                    'protocol': protocol,
                    'name': name,
                    'banner': product,
                    'leaked_hostname': leaked_hostname,
                    'leaked_domain': leaked_domain
                })
    return found_services

def load_targets(xml_file):
    """
    Parse Nmap XML file and return a LIST of Target objects
    """
    targets = []

    if not os.path.exists(xml_file):
        print(error(f"File not found: {xml_file}"))
        return targets
    
    try:
        #Load xml file into memory
        tree = ET.parse(xml_file)
        root = tree.getroot()

        #CODING: findall('host') gets every <host> block in the file
        # this handles scans where you scanned an entire subnet
        for host in root.findall('host'):
            #1 Get the IP address
            address = host.find('address')
            #esnure its an IPv4 address (ignore MAC)
            if address is not None and address.get('addrtype') == 'ipv4':
                ip_addr = address.get('addr')
                
                #2 check if the hostis actually 'up'
                status = host.find('status')
                if status is not None and status.get('state') == 'up':

                    #3 create the Target Object
                    new_target = Target(ip_addr)

                    #4 populate the services 
                    # we pass a specific 'host' XML block to the helper
                    # this ensures we don't mix up services from different IPs
                    new_target.services = _parse_service_element(host)

                    #4 we also want to grab the hostname and domain name
                    hostname_element = host.find('hostnames')
                    if hostname_element is not None:
                        #find the first <hostname> tag inside it
                        #Structure: <hostname><hostname name=domain.local".../></hostname>
                        first_hostname = hostname_element.find('hostname')
                        if first_hostname is not None:
                            #get the 'name' attribute' attribute
                            extracted_name = first_hostname.get('name')
                            new_target.hostname = extracted_name
                        #6: Fallback grabed leaked Domain/hostname from services
                        for service in new_target.services:
                            #if we still dont have a hostname, check if the a service lkeaked it
                            if not new_target.hostname and service.get('leaked_hostname'):
                                new_target.hostname = service['leaked_hostname']

                            #also check for domain name
                            if not new_target.domain and service.get('leaked_domain'):
                                new_target.domain = service['leaked_domain']
                    
                    targets.append(new_target)
                    print(info(f"Loaded Target: {ip_addr}, hostname: {new_target.hostname} | Domain: {new_target.domain} with {len(new_target.services)} services."))
    except Exception as e:
        print(error(f"Error parsing Nmap XML: {e}"))
    
    return targets