"""Airflow provider metadata. Keep discovery independent of Airflow and LDAP imports."""

from . import __version__

USER_FILTER = "(|(uid={username})(sAMAccountName={username})(mail={username}))"
SUPPORT_TIP = "Having issues? Contact your admin."


def _option(description, default=None, *, sensitive=False, example=None):
    return {
        "description": description,
        "type": "boolean" if isinstance(default, bool) else "string",
        "default": str(default) if isinstance(default, bool) else default,
        "example": example,
        "version_added": None,
        "sensitive": sensitive,
    }


def get_cli_commands():
    """No provider commands. Avoid initializing LDAP just to enumerate the CLI."""
    return []


def get_provider_info():
    options = {
        "server_uri": _option("Comma-separated LDAP or LDAPS server URIs."),
        "bind_mode": _option(
            "Search with a service account (search) or bind as the user (direct).", "search"
        ),
        "bind_dn_template": _option(
            "Direct bind DN or UPN with a single {username} placeholder.",
            example="uid={username},ou=users,dc=example,dc=com",
        ),
        "bind_dn": _option("Service account distinguished name.", sensitive=True),
        "bind_password": _option("Service account password.", sensitive=True),
        "bind_dn_secret": _option("Airflow Variable containing the service DN.", sensitive=True),
        "bind_password_secret": _option("Airflow Variable containing the service password.", sensitive=True),
        "user_search_base": _option("User search DNs as a JSON array or semicolon-separated list."),
        # Airflow 3.1 applies str.format to provider defaults. Keep the literal
        # placeholder in the example and apply USER_FILTER at lookup time.
        "user_search_filter": _option(
            "LDAP search filter with a {username} placeholder.", example=USER_FILTER
        ),
        "username_attr": _option("Login name attribute.", "uid"),
        "email_attr": _option("Email attribute.", "mail"),
        "group_search_base": _option("Base DN for group membership searches."),
        "group_member_attr": _option("Group attribute containing members.", "member"),
        "admin_groups": _option("Comma-separated administrator group CNs.", ""),
        "editor_groups": _option("Comma-separated editor group CNs.", ""),
        "viewer_groups": _option("Comma-separated viewer group CNs.", ""),
        "team_groups": _option("JSON object mapping Airflow teams to LDAP group CNs. Empty by default."),
        "start_tls": _option("Use StartTLS before binding to an LDAP server.", False),
        "verify_ssl": _option("Verify the directory server certificate.", True),
        "debug_logging": _option("Log server selection, login identity, mapped groups and role.", False),
        "post_login_redirect": _option("Fallback path after login.", ""),
        "logout_redirect": _option("Override the login page destination after logout.", ""),
        "login_tip": _option("Hint displayed on the login page.", ""),
        "support_tip": _option("Support text displayed on the login page.", SUPPORT_TIP),
    }
    return {
        "package-name": "airflow-ldap-auth-manager",
        "name": "LDAP Auth Manager",
        "description": "LDAP and Active Directory authentication for Apache Airflow.",
        "versions": [__version__],
        "cli": ["airflow_ldap_auth_manager.provider.get_cli_commands"],
        "auth-managers": ["airflow_ldap_auth_manager.LdapAuthManager"],
        "config": {
            "ldap_auth_manager": {"description": "LDAP authentication and authorization.", "options": options}
        },
    }
