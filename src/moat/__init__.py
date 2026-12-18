"""Moat: a prompt-injection firewall for AI agents."""

from .classifier import Classifier, HFClassifier
from .firewall import Firewall, guard
from .verdict import Action, Finding, Verdict

__all__ = ["Action", "Classifier", "Finding", "Firewall", "HFClassifier", "Verdict", "guard"]
__version__ = "0.1.0"
