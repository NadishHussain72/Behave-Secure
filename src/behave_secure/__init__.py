# src/behave_secure/__init__.py

"""BehaveSecure - Runtime security for AI agents."""

from .observer import BehaviorObserver
from .security_rules import DANGEROUS_COMMANDS, DANGEROUS_PATHS

__version__ = "0.1.0"
__all__ = ["BehaviorObserver", "DANGEROUS_COMMANDS", "DANGEROUS_PATHS"]