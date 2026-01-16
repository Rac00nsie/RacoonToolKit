from Modules.colors import success, error, info, banner, print_hoodie_racoon
from Modules.Target import load_targets
from Modules.WorkflowManager import WorkflowManager

import argparse
import sys


def get_args():
    """
    Parse CLI arguments for the OSCP enumeration framework.
    
    Returns:
        argparse.Namespace: Parsed arguments
    """
    parser = argparse.ArgumentParser(
        description="Native Python OSCP Enumeration Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Full enumeration with all modules
  python3 main.py -x scan.xml -u users.txt -p passwords.txt --all
  
  # SMB enumeration with spidering
  python3 main.py -x scan.xml -u admin -p password --smb --spider
  
  # LDAP and Kerberos attacks only
  python3 main.py -x scan.xml -u user -p pass --ldap --kerberos
        """
    )

    # Required arguments
    parser.add_argument(
        '-x', '--xml',
        dest="xml_file",
        required=True,
        help="Path to Nmap XML file"
    )

    # Authentication
    parser.add_argument(
        "-u", "--users",
        dest="users_file",
        help="Username or path to username wordlist"
    )
    parser.add_argument(
        '-p', "--password",
        dest="pass_file",
        help="Password or path to password wordlist"
    )
    parser.add_argument(
        '-d', '--domain',
        dest="domain",
        help="Domain name for AD authentication"
    )

    # Module selection
    parser.add_argument(
        '--all',
        action='store_true',
        help="Run all enumeration modules"
    )
    parser.add_argument(
        '--smb',
        action='store_true',
        help="Enable SMB enumeration"
    )
    parser.add_argument(
        '--ldap',
        action='store_true',
        help="Enable LDAP enumeration"
    )
    parser.add_argument(
        '--kerberos',
        action='store_true',
        help="Enable Kerberos attacks"
    )

    # SMB spidering options
    parser.add_argument(
        '--spider',
        action='store_true',
        help="Enable SMB share spidering and file download"
    )
    parser.add_argument(
        "--spider-depth",
        type=int,
        default=5,
        help="Maximum directory depth for spidering (default: 5)"
    )
    parser.add_argument(
        "--max-spider-size",
        type=int,
        default=10,
        help="Maximum file size to download in MB (default: 10)"
    )
    parser.add_argument(
        "--spider-extensions",
        type=str,
        help="Comma-separated file extensions (e.g., .ps1,.bat,.config)"
    )

    # Kerberos attack options
    parser.add_argument(
        '--asreproast',
        action='store_true',
        help="Enable AS-REP roasting attack"
    )
    parser.add_argument(
        '--kerberoast',
        action='store_true',
        help="Enable Kerberoasting attack"
    )

    return parser.parse_args()

def main():
    """
    Main orchestration function - delegates to WorkflowManager.
    This function is intentionally kept simple and clean:
    1. Parse arguments
    2. Load targets
    3. Create WorkflowManager
    4. Run enumeration
    """
    # Print the awesome hoodie raccoon banner!
    print_hoodie_racoon()
    
    # Parse CLI arguments
    args = get_args()
    
    # Load targets from Nmap XML
    print(info(f"Loading targets from {args.xml_file}..."))
    targets = load_targets(args.xml_file)
    
    if not targets:
        print(error("No targets found. Exiting."))
        sys.exit(1)
    
    print(success(f"Found {len(targets)} target(s)\n"))
    
    # Process each target
    for target in targets:
        try:
            # Add credentials from CLI if provided
            if args.users_file:
                target.add_user(args.users_file)
            if args.pass_file:
                target.add_password(args.pass_file)
            if args.domain:
                target.domain = args.domain
            
            # Display target summary
            target.summary()
            
            # Create workflow manager and run full enumeration
            workflow = WorkflowManager(target, args)
            workflow.run_full_enumeration()
            
        except KeyboardInterrupt:
            print(error("\n[!] Enumeration interrupted by user"))
            sys.exit(1)
        except Exception as e:
            print(error(f"[!] Fatal error during enumeration: {e}"))
            import traceback
            traceback.print_exc()
            continue
    
    print(success("\n" + "="*60))
    print(success("ALL TARGETS COMPLETE".center(60)))
    print(success("="*60 + "\n"))


if __name__ == "__main__":
    main()

