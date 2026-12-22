"""entry -> sink paths for apks. zero deps, pure python."""

__version__ = "0.16.0"

from .analysis import analyze, Report, VulnPath, SinkHit  # noqa: F401
