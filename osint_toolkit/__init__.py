"""Atto Shohoj OSINT Toolkit.

Public-data OSINT checks for authorized investigation and education:
phone number parsing, username presence, IP and domain lookups.
Standard library only. Original code, MIT licensed.
"""

__version__ = "0.5.0"
USER_AGENT = (
    f"AttoShohojOSINTToolkit/{__version__} "
    "(+authorized-use research tool)"
)
__all__ = ["__version__", "USER_AGENT"]
