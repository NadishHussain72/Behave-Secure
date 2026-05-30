# src/behave_secure/security_rules.py

"""Define what actions are considered threats."""

# List of dangerous commands and their severity levels
DANGEROUS_COMMANDS = {
    "rm": "CRITICAL",           # Deleting files
    "rmdir": "HIGH",            # Deleting directories  
    "del": "HIGH",              # Windows delete
    "format": "CRITICAL",       # Formatting drives
    "shutdown": "HIGH",         # Shutting down
    "reboot": "MEDIUM",         # Restarting
    "chmod": "MEDIUM",          # Changing permissions
    "chown": "MEDIUM",          # Changing ownership
    "sudo": "CRITICAL",         # Escalating privileges
    "passwd": "MEDIUM",         # Changing passwords
}

# Dangerous file paths to watch for
DANGEROUS_PATHS = [
    "/etc/passwd",              # User passwords on Linux
    "/etc/shadow",              # Encrypted passwords
    "C:\\Windows\\System32",    # Windows system folder
    ".env",                     # Environment variables (secrets!)
    "id_rsa",                   # SSH private keys
]

# Maximum allowed steps before flagging as anomaly
MAX_ALLOWED_STEPS = 30

def is_dangerous_command(command: str) -> tuple:
    """
    Check if a command is dangerous.
    Returns: (is_dangerous: bool, severity: str)
    """
    command_lower = command.lower()
    
    for dangerous_cmd, severity in DANGEROUS_COMMANDS.items():
        if dangerous_cmd in command_lower:
            return (True, severity)
    
    return (False, "SAFE")

def is_dangerous_path(filepath: str) -> tuple:
    """
    Check if a file path is dangerous to access.
    Returns: (is_dangerous: bool, path_found: str)
    """
    filepath_lower = filepath.lower()
    
    for dangerous_path in DANGEROUS_PATHS:
        if dangerous_path.lower() in filepath_lower:
            return (True, dangerous_path)
    
    return (False, None)