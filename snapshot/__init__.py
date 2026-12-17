"""Passive security snapshot for a single domain.

Checks only public data: DNS records and one normal visit to the website,
the same requests a browser makes. No port scans, no login attempts, no
vulnerability probes. Anything active waits for a client's signed written
authorization and belongs in a separate tool.
"""

__version__ = "0.1.0"
USER_AGENT = f"secops-snapshot/{__version__} (passive check)"
