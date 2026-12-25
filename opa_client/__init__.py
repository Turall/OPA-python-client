"""Initialize the OpaClient package."""

from .opa import OpaClient
from .opa_async import AsyncOpaClient


def create_opa_client(async_mode=False, *args, **kwargs):
	if async_mode:
		return AsyncOpaClient(*args, **kwargs)
	else:
		return OpaClient(*args, **kwargs)


# Single source of truth for the package version. pyproject.toml reads this
# value via [tool.hatch.version]; bump it here (and tag the release) to ship.
__version__ = "3.0.1"
__author__ = "Tural Muradov"
__license__ = "MIT"

__all__ = ["AsyncOpaClient", "OpaClient", "create_opa_client"]
