from importlib.metadata import version
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .ldap_auth_manager import LdapAuthManager

__all__ = ["LdapAuthManager"]
__version__ = version("airflow-ldap-auth-manager")


def __getattr__(name: str):
    # Airflow loads provider metadata while it is still initializing configuration.
    if name == "LdapAuthManager":
        from .ldap_auth_manager import LdapAuthManager

        return LdapAuthManager
    raise AttributeError(name)
