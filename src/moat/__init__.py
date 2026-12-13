"""Moat: a prompt-injection firewall for AI agents."""

from .firewall import Firewall, guard
from .verdict import Action, Finding, Verdict

__all__ = ["Action", "Finding", "Firewall", "Verdict", "guard"]
__version__ = "0.1.0"
