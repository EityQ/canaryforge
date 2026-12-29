"""canaryforge - canary tokens for systems you own.

Generate decoy artifacts (fake credential documents, fake config
files, canary URLs, DNS canary hostnames), record them in a local
registry, and run a small local HTTP listener that logs when a token
is triggered. Defensive use only: plant tokens in your own systems
to detect intrusion. Nothing is sent to any third-party service.
"""

__version__ = "0.1.0"
