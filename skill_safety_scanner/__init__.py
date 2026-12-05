"""Skill Safety Scanner: flags risky patterns in AI skill folders. Never runs anything it scans."""
from .scanner import Finding, ScanResult, scan_path, risk_level  # noqa: F401

__version__ = "1.0.0"
