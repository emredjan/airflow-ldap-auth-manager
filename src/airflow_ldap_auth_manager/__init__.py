from importlib.metadata import version

from .ldap_auth_manager import LdapAuthManager

__all__ = ["LdapAuthManager"]

__version__ = version("airflow-ldap-auth-manager")
