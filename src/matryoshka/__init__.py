"""entry -> sink paths for apks. zero deps, pure python."""

__version__ = "0.7.1"

from .analysis import analyze, Report, VulnPath, SinkHit  # noqa: F401
