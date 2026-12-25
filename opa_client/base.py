from abc import ABC, abstractmethod
from typing import Any

from .rego_compat import prepare_policy_for_upload, raise_rego_parse_error


class BaseClient(ABC):
	"""
	Base class for OpaClient implementations.

	This class contains common logic shared between synchronous and asynchronous clients.
	"""

	def __init__(
		self,
		host: str = "localhost",
		port: int = 8181,
		version: str = "v1",
		ssl: bool = False,
		cert: str | tuple | None = None,
		headers: dict | None = None,
		token: str | None = None,
		retries: int = 2,
		timeout: float = 1.5,
	):
		if not isinstance(port, int):
			raise TypeError("The port must be an integer")

		self.host = host.strip()
		self.port = port
		self.version = version
		self.ssl = ssl
		self.cert = cert
		self.timeout = timeout
		self.retries = retries

		self.schema = "https://" if ssl else "http://"
		self.root_url = f"{self.schema}{self.host}:{self.port}/{self.version}"

		if token:
			headers = dict(headers) if headers else {}
			headers["Authorization"] = f"Bearer {token}"
		self.headers = headers

		self._session = None  # Will be initialized in the subclass

	def _raise_rego_parse_error(self, error: dict) -> None:
		raise_rego_parse_error(error)

	def _prepare_policy_for_upload(
		self, policy: str, error: dict, rego_compat: bool
	) -> list[str]:
		return prepare_policy_for_upload(policy, error, rego_compat)

	# Abstract methods to be implemented in subclasses
	@abstractmethod
	def close_connection(self): ...

	@abstractmethod
	def check_connection(self) -> str: ...

	@abstractmethod
	def _init_session(self): ...

	@abstractmethod
	def check_health(
		self,
		query: dict[str, bool] | None = None,
		diagnostic_url: str | None = None,
	) -> bool: ...

	@abstractmethod
	def get_policies_list(self) -> list: ...

	@abstractmethod
	def get_policies_info(self) -> dict: ...

	@abstractmethod
	def update_policy_from_string(
		self, new_policy: str, endpoint: str, rego_compat: bool = True
	) -> bool: ...

	@abstractmethod
	def update_policy_from_file(
		self, filepath: str, endpoint: str
	) -> bool: ...

	@abstractmethod
	def update_policy_from_url(self, url: str, endpoint: str) -> bool: ...

	@abstractmethod
	def update_or_create_data(self, new_data: dict, endpoint: str) -> bool: ...

	@abstractmethod
	def patch_data(self, endpoint: str, patches: list) -> bool: ...

	@abstractmethod
	def get_data(
		self, data_name: str = "", query_params: dict[str, bool] | None = None
	) -> dict: ...

	@abstractmethod
	def policy_to_file(
		self,
		policy_name: str,
		path: str | None = None,
		filename: str = "opa_policy.rego",
	) -> bool: ...

	@abstractmethod
	def get_policy(self, policy_name: str) -> dict: ...

	@abstractmethod
	def delete_policy(self, policy_name: str) -> bool: ...

	@abstractmethod
	def delete_data(self, data_name: str) -> bool: ...

	@abstractmethod
	def query_rule(
		self,
		input_data: dict,
		package_path: str,
		rule_name: str | None = None,
		query_params: dict[str, bool] | None = None,
	) -> dict: ...

	@abstractmethod
	def ad_hoc_query(
		self,
		query: str,
		input_data: dict | None = None,
		query_params: dict[str, bool] | None = None,
	) -> dict: ...

	@abstractmethod
	def bulk_query_rule(
		self,
		inputs: list[dict] | dict[str, dict],
		package_path: str,
		rule_name: str | None = None,
		query_params: dict[str, bool] | None = None,
	) -> list[Any] | dict[str, Any]: ...

	@abstractmethod
	def compile_query(
		self,
		query: str,
		input_data: dict | None = None,
		unknowns: list | None = None,
		options: dict | None = None,
	) -> dict: ...

	@abstractmethod
	def get_config(self) -> dict: ...

	@abstractmethod
	def get_metrics(self) -> str: ...

	@abstractmethod
	def get_status(self) -> dict: ...

	@abstractmethod
	def wait_for_ready(
		self,
		timeout: float = 10.0,
		interval: float = 0.5,
		query: dict[str, bool] | None = None,
		diagnostic_url: str | None = None,
	) -> bool: ...
