# Airflow compatibility and regression tests

The test suite runs against Airflow 3.1.0, 3.2.1, 3.3.2 and 3.4.1 on Python 3.12 and Airflow 3.1.8 on Python 3.13. Each job installs the package, creates a temporary SQLite metadata database and mounts the LDAP routes in Airflow's core FastAPI application. The tests replace the directory boundary for HTTP requests. Separate tests use ldap3's in-memory directory and simulated TLS and connection failures. They do not verify a live LDAP server, a proxy or a browser running JavaScript.

Run in a fresh virtual environment from the repository root.

```sh
python -m pip install . pytest 'apache-airflow==3.4.1'
python -m pip check
python -m pytest -q
```

For 3.1.0 use `python -m pip install -c tests/constraints-3.1.0.txt . pytest 'apache-airflow==3.1.0'`. These test pins avoid newer logging and JWT packages incompatible with that release and select a matching FastAPI version.

For 3.1.8 use `python -m pip install -c tests/constraints-3.1.8.txt . pytest 'apache-airflow==3.1.8'`. The login regression test starts with an empty cookie jar and exercises the dashboard, configuration and menu requests with the legacy audience missing, different and matching. A separate test checks that a correctly signed token intended for another audience is rejected.

## Airflow 3.1.8 deployment notes

Live testing on Python 3.13 confirmed successful login with a custom audience in `[api_auth]` alone (compatibility warning) and with matching values in both sections (no warning). See the [configuration example](README.md#custom-jwt-audiences-on-airflow-318) for deployment order and the [redirect notes](README.md#redirects-and-temporary-401-responses) for the distinction between signed-out requests and a login loop.

## Reference review

Compared the [3.1.0 base manager](https://github.com/apache/airflow/blob/3.1.0/airflow-core/src/airflow/api_fastapi/auth/managers/base_auth_manager.py) with the [3.4.1 contract](https://github.com/apache/airflow/blob/3.4.1/airflow-core/src/airflow/api_fastapi/auth/managers/base_auth_manager.py), the [SimpleAuthManager example and login routes](https://github.com/apache/airflow/tree/3.4.1/airflow-core/src/airflow/api_fastapi/auth/managers/simple) and the [core logout handler](https://github.com/apache/airflow/blob/3.4.1/airflow-core/src/airflow/api_fastapi/core_api/routes/public/auth.py).

- Airflow owns JWT validation, revocation, refresh middleware, batch checks, resource filtering and assigned-user checks. The LDAP manager supplies identity claims and per-resource permissions. The inherited display name uses the LDAP username with a DN fallback.
- The 3.1.0 UI reads the cookie to send a bearer token. Newer releases use an HttpOnly cookie scoped to the API root. The manager uses the API token generator when available.
- The manager implements team enumeration and enforces team membership on scoped resources. The global views restricted to operators or admins in the example require LDAP admin because this plugin has no operator role. The plugin retains its existing broader read permissions for ordinary resources.
- Airflow 3.1.0 has no identity endpoint. Tests exercise authenticated menus on every version and check the identity response on the later releases.

## Repository review

| Issues and pull requests | Resolution |
| --- | --- |
| #9, #17, PRs #11 and #18 | Implemented user ID and name. Verified identity through Airflow. |
| #12, #15, PR #18 | Inherited all four batch methods. Tested mixed permissions, import errors, and an actual bulk variable import denied to a viewer and persisted for an admin. |
| #5, #16, PRs #4, #6 and #18 | Retained logout routing and cookie lifetime. Replaced manual JWT code with Airflow's signer and validator. Tested expired, malformed, unmapped and revoked tokens. The Kubernetes preload proposed in #18 is unrelated to the authentication contract and was omitted. |
| #14, PR #13 | Explicitly unbind service and user connections, release pool references, escape LDAP filters, guard empty credentials, use StartTLS before both binds and limit requested attributes and token groups. |
| #8 | Installation and dependency checks passed in clean environments including 3.2.1. The report lacks the original constraints needed to identify its resolver conflict. |
| #2 | The maintainer closed the FAB Security menu request. LDAP remains the source of role assignments. |
| PRs #1, #3, #7 and #10 | Kept the public class path, login customization and search-based bind flow. Direct bind is a separate feature and is not enabled. |

See the repository's [issues](https://github.com/emredjan/airflow-ldap-auth-manager/issues?q=is%3Aissue) and [pull requests](https://github.com/emredjan/airflow-ldap-auth-manager/pulls?q=is%3Apr) for the original reports.
