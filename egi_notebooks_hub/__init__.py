__all__ = ("__version__", "version_info")

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("egi_notebooks_hub")
except PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0"

version_info = tuple(int(p) if p.isdigit() else p for p in __version__.split("."))
