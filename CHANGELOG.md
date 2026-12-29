# Changelog

## 0.3.1

- Document how to keep the deployed Airflow version pinned when installing with pip or uv (#25).
- Add GitHub build provenance and PEP 740 publication attestations (#26). Separate TestPyPI and PyPI uploads and check both distribution hashes and publisher metadata before promotion.
- Update checkout and artifact actions to Node.js 24 (#27).
- No auth manager behavior or configuration changes from 0.3.0.

## 0.3.0

### Upgrade notes

- Configuration access now requires an admin account. Check scripts that read Airflow configuration before upgrading. Authenticated users can still load the UI through `/ui/config`.
- Existing service-account deployments keep the default `bind_mode = search`. Before switching to [direct bind](README.md#direct-bind-without-a-service-account), verify that users can read their own directory entry and group memberships.

### Authentication and provider integration

- Add optional direct LDAP DN and Active Directory UPN binds without a service account. See [#23](https://github.com/emredjan/airflow-ldap-auth-manager/pull/23). Thanks to [@dlebedev](https://github.com/dlebedev) for proposing direct bind in [#10](https://github.com/emredjan/airflow-ldap-auth-manager/pull/10).

- Register the LDAP provider, auth manager and sensitive configuration metadata with Airflow. Restrict configuration access to admins and hide unavailable menu entries ([#22](https://github.com/emredjan/airflow-ldap-auth-manager/pull/22)).
- Reuse the service connection, streamline role checks and log only mapped groups. Thanks to [@jox-gh](https://github.com/jox-gh) for the proposals in [#13](https://github.com/emredjan/airflow-ldap-auth-manager/pull/13).

## 0.2.0

### Upgrade notes

- Requires Python 3.12 or newer and Apache Airflow 3.1 or newer within the 3.x series. The previous package metadata allowed Python versions that could not import the manager.
- Existing sessions and API tokens use the old nested JWT format. Upgrade all API workers together, sign in again and replace stored tokens. Deploy configuration before restarting workers.
- Logout now returns directly to login by default. Remove an explicit `logout_redirect = /` to avoid loading the signed-out dashboard.
- Review team mappings and view permissions before upgrading. The [README](README.md) describes the access policy and Airflow 3.1.8 audience settings.

### Authentication and authorization

- Use Airflow's JWT issuance, validation, expiry handling and revocation where supported. Match the validator's audience on older releases that read different signing and validation settings. Reject tokens intended for another audience (#16).
- Implement user ID and name for the identity endpoint and assigned-user checks (#9, #17). Use Airflow's batch checks for DAGs, pools, connections and variables, including variable imports and import error listings (#12, #15).
- Add LDAP group mappings for teams and team-aware resource checks. Restrict global audit logs, unassociated import errors, global reparsing and DAG bundle views to admins.
- Support JSON and CLI token requests, proxy path prefixes, scoped session cookies and safe same-origin redirects. Preserve configured logout destinations and clear legacy root cookies.

### LDAP

- Escape LDAP filter values, reject empty credentials and ambiguous search results, and apply StartTLS to user and service binds.
- Close connections on success and failure and release pool references (#14). Bound connection and receive waits and move blocking LDAP calls off the API event loop.
- Limit fetched user attributes and JWT group claims. Return a service unavailable response for directory outages.

### Development and packaging

- Manage dependencies with uv and a committed lockfile. Build with uv_build and read the runtime version from installed distribution metadata.
- Add a five-version Airflow test matrix, regression tests with SQLite and simulated LDAP, and checks for packaged login assets and license files.
- Add a [development and release guide](DEVELOPMENT.md), [compatibility review](COMPATIBILITY.md) and opt-in PyPI publishing with uv.
