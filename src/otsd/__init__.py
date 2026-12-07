"""otsd: evidence-weighted detection of OT segmentation drift.

A reference implementation of the method titled "System and Method for
Evidence-Weighted Detection of Operational-Technology Segmentation Drift
Using Document-Derived Intent Graphs and Enforcement-Path Proofs."
"""

from .drift import analyze
from .enforce import load_rules
from .intent import load_policy
from .observe import observed_edges

__all__ = ["analyze", "load_rules", "load_policy", "observed_edges", "__version__"]
__version__ = "0.1.0"
