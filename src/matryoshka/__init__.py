"""entry -> sink paths for apks. zero deps, pure python."""

__version__ = "0.11.0"

from .analysis import analyze, Report, VulnPath, SinkHit  # noqa: F401
