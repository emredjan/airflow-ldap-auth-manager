"""Airflow provider metadata for airflow-ldap-auth-manager.

Registering this via the ``apache_airflow_provider`` entry point makes Airflow
aware of the ``[ldap_auth_manager]`` config section. This means:

* ``AIRFLOW__LDAP_AUTH_MANAGER__*`` environment variables are recognised, and
* ``airflow config list`` emits the ``[ldap_auth_manager]`` section (with the
  configured values) instead of dropping it.
"""
VERSION="0.1.2"

def get_provider_info():
    return {
        "package-name": "airflow-ldap-auth-manager",
        "name": "LDAP Auth Manager",
        "description": "LDAP-based AuthManager for Apache Airflow 3.x",
        "auth-managers": [
            "airflow_ldap_auth_manager.LdapAuthManager",
        ],
        "config": {
            "ldap_auth_manager": {
                "description": "Configuration for the LDAP auth manager.",
                "options": {
                    "server_uri": {
                        "description": "LDAP server URI(s). Comma-separated for a pool, e.g. ``ldap://host:389``.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "ldap://ldap.example.com:389",
                        "default": None,
                    },
                    "start_tls": {
                        "description": "Issue StartTLS on plain ``ldap://`` connections. Requires ldap:// (not ldaps://).",
                        "version_added": VERSION,
                        "type": "boolean",
                        "example": None,
                        "default": "false",
                    },
                    "verify_ssl": {
                        "description": "Verify the server TLS certificate.",
                        "version_added": VERSION,
                        "type": "boolean",
                        "example": None,
                        "default": "true",
                    },
                    "bind_dn": {
                        "description": "Service account DN used for privileged searches.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "cn=svc,ou=svc,dc=example,dc=com",
                        "default": None,
                    },
                    "bind_dn_secret": {
                        "description": "Name of an Airflow Variable/secret holding the bind DN (overrides ``bind_dn``).",
                        "version_added": VERSION,
                        "type": "string",
                        "example": None,
                        "default": None,
                    },
                    "bind_password": {
                        "description": "Service account password.",
                        "version_added": VERSION,
                        "type": "string",
                        "sensitive": True,
                        "example": None,
                        "default": None,
                    },
                    "bind_password_secret": {
                        "description": "Name of an Airflow Variable/secret holding the bind password (overrides ``bind_password``).",
                        "version_added": VERSION,
                        "type": "string",
                        "example": None,
                        "default": None,
                    },
                    "user_search_base": {
                        "description": "One or more DN bases to search for users. Separate multiple with ``;`` or newlines, or supply a JSON array.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "ou=people,dc=example,dc=com",
                        "default": None,
                    },
                    "user_search_filter": {
                        "description": "LDAP filter template for locating a user. ``{username}`` is substituted at runtime.",
                        "version_added": VERSION,
                        "type": "string",
                        "is_template": True,
                        "example": "(|(uid={username})(mail={username}))",
                        "default": "(|(uid={username})(sAMAccountName={username})(mail={username}))",
                    },
                    "username_attr": {
                        "description": "Attribute used as the canonical username.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "sAMAccountName",
                        "default": "uid",
                    },
                    "email_attr": {
                        "description": "Attribute used as the user email.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": None,
                        "default": "mail",
                    },
                    "group_search_base": {
                        "description": "DN base to search for the user's group memberships. If unset, no groups are resolved.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "ou=groups,dc=example,dc=com",
                        "default": None,
                    },
                    "group_member_attr": {
                        "description": "Group attribute that holds member references.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": None,
                        "default": "member",
                    },
                    "admin_groups": {
                        "description": "Comma-separated group names (cn) mapped to the Admin role.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "airflow-admins",
                        "default": "",
                    },
                    "editor_groups": {
                        "description": "Comma-separated group names (cn) mapped to the Editor role.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "airflow-editors",
                        "default": "",
                    },
                    "viewer_groups": {
                        "description": "Comma-separated group names (cn) mapped to the Viewer role.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "airflow-viewers",
                        "default": "",
                    },
                    "login_tip": {
                        "description": "Optional message shown on the login form.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": None,
                        "default": "",
                    },
                    "support_tip": {
                        "description": "Support message shown on the login form.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": None,
                        "default": "Having issues? Contact your admin.",
                    },
                    "logout_redirect": {
                        "description": "URL to redirect to after logout.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": None,
                        "default": None,
                    },
                    "post_login_redirect": {
                        "description": "Path to redirect to after a successful login when no explicit ``next`` is supplied.",
                        "version_added": VERSION,
                        "type": "string",
                        "example": "/",
                        "default": "/",
                    },
                    "debug_logging": {
                        "description": "Emit verbose LDAP diagnostic logging.",
                        "version_added": VERSION,
                        "type": "boolean",
                        "example": None,
                        "default": "false",
                    },
                },
            },
        },
    }
