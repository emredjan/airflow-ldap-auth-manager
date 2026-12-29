# Airflow LDAP Auth Manager

A drop-in **Auth Manager** for **Apache Airflow 3.x** that authenticates users against **LDAP/Active Directory** and maps LDAP groups to Airflow roles (**admin / editor / viewer**). It supports redundant LDAP servers, secure transport (LDAPS or StartTLS), and secret indirection for bind credentials via Airflow’s **Secrets Backend** (Variables).

[Development and releases](DEVELOPMENT.md) · [Changelog](CHANGELOG.md) · [Airflow compatibility](COMPATIBILITY.md)

## Features

- **LDAP/AD authentication** using [`ldap3`](https://ldap3.readthedocs.io/)
- **Group → role mapping** (admin > editor > viewer)
- **Redundancy & failover** via `ldap3.ServerPool` (ROUND_ROBIN by default)
- **TLS: LDAPS or StartTLS** (with certificate verification)
- **Secrets-friendly config:** `bind_dn_secret` and `bind_password_secret` read from Airflow Variables (resolved through your configured secrets backend)
- **Clean Airflow 3 API:** uses the Airflow SDK (`airflow.sdk.*`)
- **Simple login UI** with configurable instance name and login tip
- **Helpful logging:** logs which LDAP server the connection bound to

## Requirements

- **Python:** 3.12+
- **Airflow:** 3.1+ (Auth Manager interface & SDK)
- **Libraries:** `ldap3`, `fastapi`, `jinja2` (`fastapi` & `jinja2` is likely installed already as Airflow dependencies)
- **Optional (recommended):** a Secrets Backend (Vault, AWS Secrets Manager, GCP SM, Azure KV) configured for Airflow Variables

## Installation

Activate the environment that runs Airflow and check its version with `airflow version`. This package requires `apache-airflow`, so pip or uv can install Airflow or change its version during dependency resolution. When installing or upgrading the auth manager, choose one of the following options and run the command for your installer.

### Option 1 — Pin the installed Airflow version

Replace `3.4.1` with the exact version reported by `airflow version`.

```sh
uv pip install "apache-airflow==3.4.1" airflow-ldap-auth-manager
# or
python -m pip install "apache-airflow==3.4.1" airflow-ldap-auth-manager
```

### Option 2 — Reuse the original constraints file

Replace `/path/to/constraints.txt` with the exact file or URL used to install Airflow for this Airflow and Python version. Constraints only apply to packages they list. If the file does not pin `apache-airflow` to your installed version, add the explicit pin from option 1 to the command as well.

```sh
uv pip install -c /path/to/constraints.txt airflow-ldap-auth-manager
# or
python -m pip install -c /path/to/constraints.txt airflow-ldap-auth-manager
```

### Installing from source

For unreleased changes, run the chosen command from the checkout, replacing `airflow-ldap-auth-manager` with `.` and keeping the pin or constraints. For development, follow the [uv setup guide](DEVELOPMENT.md) in a separate checkout environment. The project's `uv sync` manages the full development environment and may remove unrelated packages.

## Configure Airflow

Install the package on each Airflow host. The `apache_airflow_provider` entry point advertises the auth manager and the `[ldap_auth_manager]` settings. Inspect the installed defaults with:

```sh
airflow config list --section ldap_auth_manager --defaults
```

Provider discovery does not select the manager or overwrite an existing configuration. Set the following in `airflow.cfg`. Service account credentials and Variable references are marked sensitive. Protect the file and limit access to configuration output.

### Enable the Auth Manager

```ini
[core]
# Fully qualified path to the auth manager class in this repo
auth_manager = airflow_ldap_auth_manager.LdapAuthManager
```


### Upgrading and signing tokens

**Upgrading from 0.2.0 to 0.3.0.** Existing service accounts need no bind configuration changes. Review any integrations that read Airflow configuration with a viewer or editor account. They now require admin access. [Direct bind](#direct-bind-without-a-service-account) is optional.

**Upgrading from before 0.2.0.** Tokens issued before 0.2.0 have a nested user payload and are rejected. Upgrade all API servers together, clear old browser cookies and replace stored API tokens. Run Airflow's normal database migrations before starting upgraded servers.

Use the same strong signing key on all API servers, for example via `AIRFLOW__API_AUTH__JWT_SECRET` from a secret store. Airflow handles signing, validation, expiry and revocation. Leave audience and issuer options unset unless you need custom values.

#### Custom JWT audiences on Airflow 3.1.8

Airflow 3.1.8 reads the signing audience from `[api]` and the validation audience from `[api_auth]`. If you already use a custom audience, keep your own value. Both configurations below work with this manager.

| Configuration | What happens on 3.1.8 |
| --- | --- |
| Custom `jwt_audience` only in `[api_auth]` | If the signer defaults to a different audience, the manager logs `Airflow JWT audiences differ. Signing for the API validator's audience.` and issues a token for the validator's audience. |
| Same `jwt_audience` in both sections | Airflow already signs for the expected audience. The manager issues no mismatch warning. |

For example, to avoid the warning on 3.1.8, use matching values.

```ini
[api_auth]
jwt_audience = urn:airflow.apache.org:api

[api]
jwt_audience = urn:airflow.apache.org:api
```

On Airflow 3.4.1 use only `[api_auth]` for this setting. The compatibility fix leaves validation intact. Tokens issued for a different audience are still rejected.

**Deploy the configuration before restarting all API server workers.** Airflow caches the signer and validator. With systemd, confirm the service uses the intended configuration file and environment overrides, then restart the API service (for example, `sudo systemctl restart airflow-api-server`). A new shell can show updated values while the running workers still use the old ones.

### Access policy

LDAP group CNs match case-insensitively. The highest matching role wins. Unmapped users cannot sign in. No FAB Security pages or local role database are installed.

| Role | Access |
| --- | --- |
| Viewer | Ordinary reads, including connections and variables. Grant only to trusted users. |
| Editor | Viewer access plus writes Airflow identifies as DAG run operations. |
| Admin | All resources and teams, including global audit logs, unassociated import errors, global reparsing and DAG bundle views. |

**Permission change in 0.3.0.** Only admins can read or change Airflow configuration. The Config and DAG Bundles menu entries are hidden from viewers and editors where available. Endpoint checks also apply to direct API requests. Airflow's own configuration exposure settings still apply to admins. The UI bootstrap endpoint `/ui/config` remains available to authenticated users.

The legacy backfill hook requires admin for writes. Newer Airflow routes using the DAG run hook follow editor permissions. For assigned human-in-the-loop tasks, use the user's LDAP DN as the Airflow user ID. Airflow also checks the task operation permission.

For multi-team deployments, add a JSON mapping under `[ldap_auth_manager]` and create matching Airflow teams. Team names are case-sensitive. For example, a viewer in `engineering` can read resources assigned to `blue`.

```ini
team_groups = {"blue": ["engineering"], "green": ["analytics", "finance"]}
```

Membership alone grants no role. Non-admins need a matching group for named teams on DAGs, pools, variables, connections and team-aware views. An omitted mapping denies them access to named teams. Checks without a team use the global role. Airflow determines which operations supply team information.

### Login and API clients

Post JSON containing `username` and `password` to `/auth/token` or `/auth/token/cli`. Use the returned `access_token` as a bearer token. The CLI endpoint uses `jwt_cli_expiration_time`. Browser forms get a redirect and a session cookie with a lifetime matching the JWT. Configure `[api] base_url` for a proxy prefix and forward the original HTTPS scheme.

Only mapped groups are stored in the signed token. Group membership is a snapshot at login. Changing LDAP membership does not immediately invalidate tokens. Use appropriate token lifetimes and revoke sessions where supported. On 3.1.0 logout clears the browser cookie and existing bearer tokens remain valid until expiry.

### LDAP settings

Add a section for the LDAP auth manager (adjust to your environment):

```ini
[ldap_auth_manager]
server_uri = ldaps://ldap1.example.com:636,ldaps://ldap2.example.com:636
bind_dn =
bind_password =
bind_dn_secret = secret/path/to/airflow/variable/for/bind_dn
bind_password_secret = path/to/airflow/variable/for/bind_password
user_search_base = OU=Users,DC=company_name
user_search_filter = (|(uid={username})(sAMAccountName={username})(mail={username}))
group_search_base = OU=Groups,DC=company_name
group_member_attr = member
admin_groups = airflow-admins
editor_groups = airflow-editors
viewer_groups = airflow-viewers,airflow-auditors
username_attr = uid
email_attr = mail
start_tls = false
verify_ssl = true
post_login_redirect = /
debug_logging = false
```

Environment variable overrides are supported in the standard Airflow fashion, for example

`AIRFLOW__LDAP_AUTH_MANAGER__BIND_DN_SECRET=api_server/ldap_auth_manager/bind_dn`


### Direct bind without a service account

The default `bind_mode = search` retains service-account lookup. Choose `direct` when the directory accepts a predictable login identity and each user can read their own entry and the groups needed for role and team mapping. Direct mode skips the service credentials and their Variable lookups. A failed login never falls back to another bind mode.

Use **one** of these configurations. In both examples the user enters `alice` and their password. Configure TLS and replace the sample DNs, domain and group names for your directory.

#### LDAP distinguished name (DN)

```ini
[ldap_auth_manager]
server_uri = ldaps://ldap.example.com:636
bind_mode = direct
bind_dn_template = uid={username},ou=users,dc=example,dc=com
group_search_base = ou=groups,dc=example,dc=com
group_member_attr = member
viewer_groups = airflow-viewers
```

The placeholder must occupy the entire first RDN value. The manager escapes it and reads that exact DN with a base-object search. The template fixes the subtree, so `user_search_base` is unused in this mode.

#### Active Directory user principal name (UPN)

```ini
[ldap_auth_manager]
server_uri = ldaps://ad.example.com:636
bind_mode = direct
bind_dn_template = {username}@example.com
user_search_base = DC=example,DC=com
username_attr = sAMAccountName
group_search_base = OU=Groups,DC=example,DC=com
group_member_attr = member
viewer_groups = airflow-viewers
```

Enter the local part only. After binding as `alice@example.com`, the manager searches exactly one configured base for that `userPrincipalName`. It requires a single result and uses the returned DN as the Airflow user ID. Direct binds disable referral following. Choose a server and base that can resolve users and groups locally.

Both modes require `group_search_base` and a matching role. Direct mode checks DN membership using the resolved DN. For `memberUid`, set `username_attr` to a trusted, unique directory attribute. Missing values grant no membership. An explicitly configured `user_search_filter` further restricts the identity lookup. Review any filter copied from search mode, especially if your directory lacks the referenced attributes.

To verify a deployment, sign in with a mapped user, check the displayed name and team access, then confirm that a bad password and an unmapped account both fail. If the directory restricts self-service group reads, use search mode with a read-only service account.

### Branding & login hint (optional)

```ini
[api]
# Human-friendly name for titles/headers on the login page
instance_name = Company Airflow

[ldap_auth_manager]
# Optional helper text shown under "Sign in"
login_tip = Using your Company credentials
```

Restart the api-server after changes.

## Configuration reference

``` ini
[ldap_auth_manager]
# LDAP authentication/authorization settings for LdapAuthManager.
# This section supports multiple redundant servers, secure transport (LDAPS or StartTLS),
# and secret indirection for bind credentials via Airflow’s Secrets Backend.

# Comma-separated list of LDAP server URIs.
# - Supports ldap:// and ldaps:// schemes.
# - When multiple URIs are provided, the manager builds an ldap3 ServerPool with ROUND_ROBIN
#   strategy for load distribution and failover.
# - For ldaps://, TLS is implicit from connect; for ldap:// + start_tls=true, StartTLS is
#   negotiated before bind.
# - Mixing ldaps:// with start_tls=true is not meaningful; prefer one approach.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__SERVER_URI
#
server_uri = ldaps://ldap1.example.com:636,ldaps://ldap2.example.com:636

# Default search mode. For direct mode choose a template from the examples above.
# Variables: AIRFLOW__LDAP_AUTH_MANAGER__BIND_MODE, AIRFLOW__LDAP_AUTH_MANAGER__BIND_DN_TEMPLATE
bind_mode = search
# bind_dn_template = uid={username},ou=users,dc=example,dc=com

# Name of the Airflow Variable that contains the LDAP bind DN (service account).
# The Variable is resolved through the configured Secrets Backend (e.g. Vault, AWS SM, etc.).
# If set, any plaintext `bind_dn` value is ignored. Leave empty to attempt anonymous bind.
# Remember: This needs to be set in the "Airflow/Variables" section in your secret manager,
# NOT "Airflow/Config"!
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__BIND_DN_SECRET
#
bind_dn_secret = secret/path/to/airflow/variable/for/bind_dn
bind_dn =

# Name of the Airflow Variable that contains the LDAP bind password (service account).
# The Variable is resolved through the configured Secrets Backend.
# If set, any plaintext `bind_password` value is ignored.
# Remember: This needs to be set in the "Airflow/Variables" section in your secret manager,
# NOT "Airflow/Config"!
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__BIND_PASSWORD_SECRET
#
bind_password_secret = path/to/airflow/variable/for/bind_password
bind_password =

# Base DN under which user entries are searched.
# Example (Active Directory): OU=Users,OU=Country,DC=example,DC=com
# Supports multiple base DNs, separated by newlines, semicolons, or as a JSON array.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__USER_SEARCH_BASE
#
user_search_base = OU=Users,DC=company_name

# LDAP filter template to locate the authenticating user.
# The literal "{username}" placeholder is replaced with the submitted login identifier.
# Must be a valid RFC 4515 filter. The username value is safely escaped before substitution.
# Example: (|(uid={username})(sAMAccountName={username})(mail={username}))
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__USER_SEARCH_FILTER
#
user_search_filter = (|(uid={username})(sAMAccountName={username})(mail={username}))

# Base DN under which group entries are searched for authorization.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__GROUP_SEARCH_BASE
#
group_search_base = OU=Groups,DC=company_name

# The group attribute that lists membership (DNs of user entries).
# Common values:
#   - Active Directory: member
#   - RFC2307/posix groups: memberUid (then matching is by username instead of DN)
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__GROUP_MEMBER_ATTR
#
group_member_attr = member

# Comma-separated list of groups that grant the Airflow "admin" role.
# Values can be group CNs under group_search_base (matching is case-insensitive).
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__ADMIN_GROUPS
#
admin_groups = airflow-admins


# Comma-separated list of groups that grant the Airflow "editor" role.
# Leave empty to disable this mapping.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__EDITOR_GROUPS
#
editor_groups = airflow-editors

# Comma-separated list of groups that grant the Airflow "viewer" role.
# Users are mapped to the highest role matched (admin > editor > viewer).
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__VIEWER_GROUPS
#
viewer_groups = airflow-viewers,airflow-auditors

# Attribute on the user entry to use as the Airflow username.
# Typical values: uid, sAMAccountName, userPrincipalName
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__USERNAME_ATTR
#
username_attr = uid

# Attribute on the user entry that contains the email address.
# Typical values: mail, userPrincipalName
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__EMAIL_ATTR
#
email_attr = mail

# Whether to perform StartTLS on ldap:// connections before bind.
# - true  : Use StartTLS (only applies to ldap:// URIs).
# - false : Do not use StartTLS. For ldaps:// URIs, TLS is already implicit.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__START_TLS
#
start_tls = false

# Whether to verify the server certificate for TLS (ldaps or StartTLS).
# Set to true in production with a valid trust store. Set to false only for testing.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__VERIFY_SSL
#
verify_ssl = true

# Path (relative to the Airflow web root) to redirect a user after successful login.
# Example: "/" or "/home"
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__POST_LOGIN_REDIRECT
#
post_login_redirect = /

# Leave unset to return to the login page, including any API base path.
# An explicit value overrides the request's next parameter.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__LOGOUT_REDIRECT
#
# logout_redirect = /signed-out

# Enable debug logging for LDAP operations.
# This can be useful to troubleshoot LDAP issues, but beware that it may log
# sensitive information such as usernames and group names.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__DEBUG_LOGGING
#
debug_logging = false

# Optional login hint shown under "Sign in" title. Leave empty to hide.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__LOGIN_TIP
#
login_tip = Using your Company credentials

# Optional override to the support hint shown under the "Sign in" button.
#
# Variable: AIRFLOW__LDAP_AUTH_MANAGER__SUPPORT_TIP
#
support_tip = Having issues? Raise a ticket to the helpdesk.
```


## UI & templates

- Login template: `ldap_login.html`
- Static assets are served under `/auth/static/` (e.g. `/auth/static/style.css`, `/auth/static/airflow.svg`)
- Form posts to `/auth/token`

If you see 404 Not Found for `/auth/static/...`, ensure the StaticFiles mount path in your FastAPI router matches the URLs used in the template.

## Logging & diagnostics

If `debug_logging = true` in config:

Search mode keeps one service connection for user and group lookup and verifies the password on a separate connection. Both are closed after each attempt. Login diagnostics include only group CNs configured for a role or team. Usernames and mapped group names may still be sensitive.

Example of a service connection log:

```log
LDAP bound to ldaps://ldap2.example.com:636 (pool_strategy=ROUND_ROBIN, start_tls=False)
```
Optionally, it can log the authenticated identity via the LDAP `whoami` extended operation.

## Security notes

- **Choose one TLS mode:** either `ldaps://...` or `ldap://` with `start_tls=true`. Mixing them is discouraged.
- Keep `verify_ssl = true` in production and ensure your trust store contains the issuing CA(s).
- Bind credentials should preferably be supplied via `*_secret` indirection (Variables → Secrets Backend), not plaintext.

## Troubleshooting

### Redirects and temporary 401 responses

Opening the dashboard while signed out can trigger several HTTP 401 responses from protected endpoints such as `/ui/config` and `/ui/auth/menus` before Airflow sends the browser to login. Open `/auth/login` directly to avoid this initial dashboard load. Include any configured API path prefix.

After logout, the manager now returns directly to login by default. **Remove an existing `logout_redirect = /`** (or the matching environment override) to use this default. An explicit `/` still loads the dashboard and may produce those temporary 401s. With no override, a safe same-origin `next` on `/auth/logout` takes precedence over the login page.

If the browser returns to login **after submitting valid credentials**, check the API worker logs. A dashboard response that deletes `_token` with `Max-Age=0` followed by 401s can indicate token rejection. If the logs say `Audience doesn't match`, check the deployed audience settings and worker restart order above. Never share raw cookies or JWTs.

### LDAP and static files

- **Can’t bind / invalid credentials:** test with `ldapsearch` using the same DN/password and base/filter.
- **User not found:** verify `user_search_base` and `user_search_filter` (remember `{username}` substitution).
- **Group mapping not applied:** confirm `group_search_base`, `group_member_attr`, and that your groups are in the configured bases.
- **TLS errors:** verify certificates and CA chain; ensure the hostname matches the server certificate CN/SAN.
- **Static assets 404:** check the FastAPI `StaticFiles` mount matches `/auth/static`.

## Contributing

Issues and PRs are welcome. Please include:

- A clear description of the problem or feature
- Repro steps or tests when possible
- Your Airflow, Python, and LDAP server versions
