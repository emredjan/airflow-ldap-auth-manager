import os
import secrets
import tempfile

# Never run migrations or revocation tests against a developer's database.
home = tempfile.TemporaryDirectory()
for key in list(os.environ):
    if key.startswith("AIRFLOW__") or key == "AIRFLOW_CONFIG":
        del os.environ[key]
os.environ.update(
    AIRFLOW_HOME=home.name,
    AIRFLOW__DATABASE__SQL_ALCHEMY_CONN=f"sqlite:///{home.name}/airflow.db",
    AIRFLOW__CORE__AUTH_MANAGER="airflow_ldap_auth_manager.LdapAuthManager",
    AIRFLOW__CORE__LOAD_EXAMPLES="False",
    AIRFLOW__API_AUTH__JWT_SECRET=secrets.token_hex(40),
    AIRFLOW__LDAP_AUTH_MANAGER__SERVER_URI="ldap://localhost",
    AIRFLOW__LDAP_AUTH_MANAGER__USER_SEARCH_BASE="dc=test",
    AIRFLOW__LDAP_AUTH_MANAGER__VIEWER_GROUPS="read",
    AIRFLOW__LDAP_AUTH_MANAGER__EDITOR_GROUPS="run",
    AIRFLOW__LDAP_AUTH_MANAGER__ADMIN_GROUPS="root",
    AIRFLOW__LDAP_AUTH_MANAGER__TEAM_GROUPS='{"blue":["engineering"]}',
)
