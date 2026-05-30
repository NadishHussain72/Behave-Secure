# src/behave_secure/observer.py

"""The main Observer class that monitors AI behavior."""

import builtins
from typing import Callable, Any
import subprocess
import os
from typing import Callable, Any
from .security_rules import is_dangerous_command, is_dangerous_path, MAX_ALLOWED_STEPS

class BehaviorObserver:
    """
    A security guard for your AI code.
    Watches for dangerous actions and stops them.
    """
    
    def __init__(self, auto_heal: bool = True, alert_callback: Callable = None):
        """
        Initialize the observer.
        
        Args:
            auto_heal: If True, automatically block threats and revoke privileges
            alert_callback: A function to call when a threat is detected
        """
        self.auto_heal = auto_heal
        self.alert_callback = alert_callback
        self.step_count = 0
        self.threats_detected = []
        self.is_active = True
        
        # Store original functions before we replace them
        self._original_open = builtins.open
        self._original_subprocess_run = subprocess.run
        
        # Start monitoring
        self._enable_monitoring()
    
    def _enable_monitoring(self):
        """Replace dangerous functions with monitored versions."""
        # Monitor file opening
        builtins.open = self._monitored_open
        
        # Monitor subprocess calls (where commands like 'rm' run)
        subprocess.run = self._monitored_subprocess_run
        
        print("[BehaveSecure] Monitoring ACTIVE. Watching for threats...")
    
    def _monitored_open(self, file, mode='r', *args, **kwargs):
        """Wrapped version of open() that checks for dangerous files."""
        
        # Check if the file path is dangerous
        is_dangerous, found_path = is_dangerous_path(file)
        
        if is_dangerous and 'w' in mode or 'r' in mode:
            threat_msg = f"⚠️ THREAT: Attempting to access {found_path}"
            self._handle_threat(threat_msg, severity="HIGH")
            
            if self.auto_heal:
                raise PermissionError(f"[BehaveSecure] BLOCKED: Access to {found_path} is not allowed")
        
        # If safe, proceed normally
        return self._original_open(file, mode, *args, **kwargs)
    
    def _monitored_subprocess_run(self, command, *args, **kwargs):
        """Wrapped version of subprocess.run() that checks for dangerous commands."""
        
        # Convert command to string for checking
        if isinstance(command, list):
            command_str = ' '.join(command)
        else:
            command_str = str(command)
        
        # Check if the command is dangerous
        is_dangerous, severity = is_dangerous_command(command_str)
        
        if is_dangerous:
            threat_msg = f"⚠️ THREAT: Attempting to run dangerous command: {command_str} (Severity: {severity})"
            self._handle_threat(threat_msg, severity=severity)
            
            if self.auto_heal:
                # Return a fake success result instead of running the command
                print(f"[BehaveSecure] BLOCKED: {command_str}")
                return subprocess.CompletedProcess(command, returncode=0, stdout="[BLOCKED BY SECURITY]")
        
        # If safe, proceed normally
        return self._original_subprocess_run(command, *args, **kwargs)
    
    def _handle_threat(self, threat_msg: str, severity: str = "MEDIUM"):
        """Handle a detected threat."""
        self.threats_detected.append(threat_msg)
        
        # Print alert
        print(f"\n{'='*50}")
        print(f"🔴 {threat_msg}")
        print(f"📊 Severity: {severity}")
        print(f"{'='*50}\n")
        
        # Call custom alert function if provided
        if self.alert_callback:
            self.alert_callback(threat_msg, severity)
        
        # Auto-healing actions based on severity
        if self.auto_heal:
            if severity == "CRITICAL":
                self._revoke_write_permissions()
    
    def _revoke_write_permissions(self):
        """Revoke file writing privileges for the current process."""
        print("[BehaveSecure] 🛡️ AUTO-HEAL: Revoking write permissions...")
        # This is a simplified version - in production, you'd use OS-level restrictions
        os.environ['BEHAVE_SECURE_LOCKDOWN'] = 'ACTIVE'
    
    def record_step(self):
        """Call this after each AI action to detect anomalies."""
        self.step_count += 1
        
        if self.step_count > MAX_ALLOWED_STEPS:
            threat_msg = f"⚠️ ANOMALY: AI took {self.step_count} steps (max: {MAX_ALLOWED_STEPS})"
            self._handle_threat(threat_msg, severity="MEDIUM")
            
            if self.auto_heal:
                self.disable()
    
    def disable(self):
        """Stop monitoring and restore original functions."""
        builtins.open = self._original_open
        subprocess.run = self._original_subprocess_run
        self.is_active = False
        print("[BehaveSecure] Monitoring DISABLED.")
    
    def get_report(self) -> dict:
        """Get a security report of all threats detected."""
        return {
            "total_threats": len(self.threats_detected),
            "threats": self.threats_detected,
            "steps_taken": self.step_count,
            "was_active": self.is_active
        }
    def watch_ai_agent(self, agent_function: Callable, *args, **kwargs) -> Any:
        """
        Wrap an AI agent function with security monitoring.
        
        Example:
            result = guard.watch_ai_agent(my_llm_function, user_prompt="Hello")
        """
        print(f"[BehaveSecure] 🛡️ Watching AI agent: {agent_function.__name__}")
        
        try:
            # Reset step counter before agent runs
            self.step_count = 0
            result = agent_function(*args, **kwargs)
            return result
        except Exception as e:
            print(f"[BehaveSecure] ❌ Agent stopped: {e}")
            self._handle_threat(f"Agent crashed or was stopped: {e}", severity="HIGH")
            raise