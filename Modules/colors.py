"""
Color utility for terminal output
Uses ANSI escape codes for cross-platform terminal colors
"""

class Colors:
    """ANSI color codes for terminal output"""
    # Text colors
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    GREY = '\033[90m'

    
    # Styles
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    
    # Reset
    RESET = '\033[0m'
    
    @staticmethod
    def disable():
        """Disable colors (useful for log files)"""
        Colors.RED = ''
        Colors.GREEN = ''
        Colors.YELLOW = ''
        Colors.BLUE = ''
        Colors.MAGENTA = ''
        Colors.CYAN = ''
        Colors.WHITE = ''
        Colors.BOLD = ''
        Colors.UNDERLINE = ''
        Colors.RESET = ''

# ----------------------------------------------------------------------
# BANNER
# ----------------------------------------------------------------------

def print_hoodie_racoon():
    W = Colors.WHITE
    G = Colors.GREY
    B = Colors.BOLD
    R = Colors.RESET
    
    # This uses a wide character set for "photorealistic" shading
    banner = fr"""
{G}
             ...  ..       ..  ...
          ..CKO:..lkl.....ckl..cOXx..
        ..oXXXXOcckXXkookOKXkooOXXXXd..
       .ckXXXXXXXKKXXXXXXXXXXKKXXXXXXkc.
     .:kXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXk:.
    .oXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXo.
   .dXXXXXXXXXXXXK00XXXXXXXXK00XXXXXXXXXXXXd.
  .dXXXXXXXXXXXKkolld0XXXX0dlloxKXXXXXXXXXXXd.
  cXXXXXXXXXXXXk.....oXXXXd.....dXXXXXXXXXXXXc
 .OXXXXXXXXXXXXk. {W}..{G} .dXXXXb. {W}..{G} .dXXXXXXXXXXXXO.
 :XXXXXXXXXXXXXXOddOXXXXXXXOddOXXXXXXXXXXXXXX:
 lXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXl
 :XXXXXXXXXXXXX0ooookXXXXXkooooxXXXXXXXXXXXXX:
 .OXXXXXXXXXXXXd....:KXXXXc....:KXXXXXXXXXXXX.
  oXXXXXXXXXXXXX0kk0XXXXXXX0kk0XXXXXXXXXXXXXo
  .dXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXd.
   .oXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXo.
     .ckXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXkc.
       .;dKXXXXXXXXXXXXXXXXXXXXXXXXXd;.
          .:d0XXXXXXXXXXXXXXXXXX0d:.
              ..:ldk000000kdl:..
{R}
    {B}   R A C C O O N   T O O L K I T   {R}
    """
    print(banner)

# ----------------------------------------------------------------------
# HELPER FUNCTIONS
# ----------------------------------------------------------------------

def success(msg):
    """Green success message with [+] prefix"""
    return f"{Colors.GREEN}[+]{Colors.RESET} {msg}"

def error(msg):
    """Red error message with [!] prefix"""
    return f"{Colors.RED}[!]{Colors.RESET} {msg}"

def warning(msg):
    """Yellow warning message with [!] prefix"""
    return f"{Colors.YELLOW}[!]{Colors.RESET} {msg}"

def info(msg):
    """Blue info message with [*] prefix"""
    return f"{Colors.CYAN}[*]{Colors.RESET} {msg}"

def critical(msg):
    """Bold red critical message with [!!!] prefix"""
    return f"{Colors.BOLD}{Colors.RED}[!!!]{Colors.RESET} {msg}"

def pwned(msg):
    """Magenta "pwned" style message with [***] prefix"""
    return f"{Colors.BOLD}{Colors.MAGENTA}[***]{Colors.RESET} {msg}"

def vuln(msg):
    """Bold yellow vulnerability message"""
    return f"{Colors.BOLD}{Colors.YELLOW}[VULN]{Colors.RESET} {msg}"

def header(msg):
    """Cyan header/section message"""
    return f"{Colors.BOLD}{Colors.CYAN}{msg}{Colors.RESET}"

def banner(port, service_name=""):
    """
    Creates a colorful banner for port enumeration
    Usage: banner(445, "SMB") or banner(22, "SSH")
    """
    # Map common ports to colors for visual distinction
    color_map = {
        22: Colors.GREEN,      # SSH
        80: Colors.BLUE,       # HTTP
        443: Colors.BLUE,      # HTTPS
        445: Colors.MAGENTA,   # SMB
        139: Colors.MAGENTA,   # NetBIOS
        389: Colors.CYAN,      # LDAP
        636: Colors.CYAN,      # LDAPS
        3389: Colors.YELLOW,   # RDP
        21: Colors.GREEN,      # FTP
        25: Colors.RED,        # SMTP
    }
    
    # Get color for this port, default to white
    port_color = color_map.get(port, Colors.WHITE)
    
    # Auto-detect service name if not provided
    if not service_name:
        service_map = {
            22: "SSH",
            80: "HTTP",
            443: "HTTPS",
            445: "SMB",
            139: "NetBIOS-SSN",
            389: "LDAP",
            636: "LDAPS",
            3389: "RDP",
            21: "FTP",
            25: "SMTP",
            53: "DNS",
            88: "Kerberos",
            3306: "MySQL",
            5432: "PostgreSQL",
            1433: "MSSQL",
        }
        service_name = service_map.get(port, "UNKNOWN")
    
    # Create the banner
    width = 60
    line = "=" * width
    port_text = f"PORT {port} - {service_name.upper()}"
    padding = (width - len(port_text)) // 2
    
    banner_text = f"\n{port_color}{Colors.BOLD}{line}{Colors.RESET}\n"
    banner_text += f"{port_color}{Colors.BOLD}{' ' * padding}{port_text}{Colors.RESET}\n"
    banner_text += f"{port_color}{Colors.BOLD}{line}{Colors.RESET}\n"
    
    return banner_text


