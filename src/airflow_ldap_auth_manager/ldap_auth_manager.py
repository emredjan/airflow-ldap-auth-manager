"""
LdapAuthManager for Apache Airflow 3.1+

"""

from __future__ import annotations

import json
import logging
import re
import ssl
from collections.abc import Iterable
from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, TypedDict, override
from urllib.parse import urlencode, urlsplit

from airflow.api_fastapi.auth.managers.base_auth_manager import (
    COOKIE_NAME_JWT_TOKEN,
    BaseAuthManager,
    ResourceMethod,
)
from airflow.api_fastapi.auth.managers.models import resource_details as rd
from airflow.api_fastapi.auth.managers.models.base_user import BaseUser
from airflow.configuration import conf
from airflow.sdk import Variable
from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader
from ldap3 import (
    ALL,
    BASE,
    DEREF_NEVER,
    ROUND_ROBIN,
    SUBTREE,
    Connection,
    Server,
    ServerPool,
    Tls,
)
from ldap3.core.exceptions import LDAPBindError, LDAPException
from ldap3.core.results import RESULT_SUCCESS
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn, parse_dn
from starlette.concurrency import run_in_threadpool

from .provider import SUPPORT_TIP, USER_FILTER

log = logging.getLogger("airflow.auth.ldap")


class AuthenticatedUserData(TypedDict, total=False):
    """LDAP authentication payload produced by :class:`LdapClient`."""

    dn: str
    attrs: dict[str, Any]
    username: str | None
    email: str | None
    groups: list[str]


def _get_sensitive(section: str, key: str) -> str | None:
    """Return a potentially secret value stored either in Variables or airflow.cfg."""
    # 1) Secret indirection via Variables/secret backend
    secret_name = conf.get(section, f"{key}_secret", fallback=None)
    if secret_name:
        val = Variable.get(secret_name, default=None)
        if val:
            return val
    # 2) Plaintext fallback from airflow.cfg
    return conf.get(section, key, fallback=None)


def _listify_bases(val: str | None) -> list[str]:
    """Parse DN bases supplied either as JSON or separated by semicolons/newlines."""
    if not val:
        return []
    s = val.strip()
    # If someone gave us JSON, use it
    if s.startswith("["):
        try:
            arr = json.loads(s)
            return [x.strip() for x in arr if isinstance(x, str) and x.strip()]
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON in user_search_base") from exc
    # Otherwise split on semicolons or newlines (never commas!)
    parts = re.split(r"[;\n]+", s)
    return [p.strip() for p in parts if p.strip()]


# -----------------------------
# User model
# -----------------------------
@dataclass
class LdapUser(BaseUser):
    """Airflow user representation enriched with LDAP metadata."""

    user_id: str
    username: str | None = None
    email: str | None = None
    groups: list[str] = field(default_factory=list)

    def get_id(self) -> str:
        return self.user_id

    def get_name(self) -> str:
        return self.username or self.user_id


class Role(IntEnum):
    """Simple role ladder used for authorization checks."""

    NONE = 0
    VIEWER = 1
    EDITOR = 2
    ADMIN = 3


# -----------------------------
# Helper: LDAP access
# -----------------------------
class LdapClient:
    """Wrapper around :mod:`ldap3` interactions for authentication searches."""

    def __init__(self):
        """Initialise server pool and cached configuration values."""
        uris = [uri.strip() for uri in conf.get("ldap_auth_manager", "server_uri").split(",")]

        mode = conf.get("ldap_auth_manager", "bind_mode", fallback="search").strip().lower()
        if mode not in {"search", "direct"}:
            raise ValueError("ldap_auth_manager.bind_mode must be search or direct")
        self._direct = mode == "direct"
        self._user_bases = _listify_bases(conf.get("ldap_auth_manager", "user_search_base", fallback=""))
        self._user_filter_tpl = conf.get("ldap_auth_manager", "user_search_filter", fallback=None)
        if self._direct:
            self._configure_direct()
        else:
            if not self._user_bases:
                raise ValueError("ldap_auth_manager.user_search_base must be set to at least one DN")
            self._user_filter_tpl = self._user_filter_tpl or USER_FILTER
            self._bind_dn = _get_sensitive("ldap_auth_manager", "bind_dn")
            self._bind_pw = _get_sensitive("ldap_auth_manager", "bind_password")

        self._group_base = conf.get("ldap_auth_manager", "group_search_base", fallback=None)
        if self._direct and not self._group_base:
            raise ValueError("Direct bind requires group_search_base for role mapping")
        self._group_member_attr = conf.get("ldap_auth_manager", "group_member_attr", fallback="member")
        self._username_attr = conf.get("ldap_auth_manager", "username_attr", fallback="uid")
        self._email_attr = conf.get("ldap_auth_manager", "email_attr", fallback="mail")
        self._start_tls = conf.getboolean("ldap_auth_manager", "start_tls", fallback=False)
        self._verify_ssl = conf.getboolean("ldap_auth_manager", "verify_ssl", fallback=True)
        self._debug_logging = conf.getboolean("ldap_auth_manager", "debug_logging", fallback=False)

        servers = []
        for uri in uris:
            lower_uri = uri.lower()
            use_ssl = lower_uri.startswith("ldaps://")
            tls = None
            if use_ssl or self._start_tls:
                # ``Tls`` handles certificate verification; disable only when explicitly requested.
                tls = Tls(
                    validate=ssl.CERT_REQUIRED if self._verify_ssl else ssl.CERT_NONE,
                )
            servers.append(Server(uri, use_ssl=use_ssl, get_info=ALL, tls=tls, connect_timeout=10))

        self._servers = ServerPool(servers, pool_strategy=ROUND_ROBIN, active=1)

    def _configure_direct(self):
        template = conf.get("ldap_auth_manager", "bind_dn_template", fallback="").strip()
        self._upn = bool(re.fullmatch(r"\{username\}@[A-Za-z0-9][A-Za-z0-9.-]*", template))
        if self._upn:
            if len(self._user_bases) != 1:
                raise ValueError("Direct UPN bind requires exactly one user_search_base")
        elif re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]*=\{username\},[^{}]+", template):
            try:
                parse_dn(template.format(username="example"))
            except LDAPException as exc:
                raise ValueError("Invalid DN in bind_dn_template") from exc
        else:
            raise ValueError(
                "bind_dn_template must be a DN like uid={username},dc=example or a UPN like {username}@example.com"
            )
        self._bind_template = template

    @contextmanager
    def _connection(self, dn, password):
        # ldap3 restores the original bound state on context exit. Own the
        # connection before binding so even a failed StartTLS/bind is cleaned up.
        if self._start_tls and any(s.ssl for s in self._servers.servers):
            raise ValueError("start_tls=true requires ldap:// servers")
        conn = Connection(
            self._servers,
            user=dn,
            password=password,
            auto_bind=False,
            auto_referrals=not self._direct,
            receive_timeout=15,
        )
        try:
            if self._start_tls and not conn.start_tls():
                raise ConnectionError("LDAP StartTLS failed")
            if not conn.bind():
                raise LDAPBindError("LDAP bind failed")
            yield conn
        finally:
            try:
                conn.unbind()
            finally:
                # ldap3 keeps strong references to connections (including credentials).
                self._servers.pool_states.pop(conn, None)

    @contextmanager
    def _service_conn(self):
        with self._connection(self._bind_dn or None, self._bind_pw or None) as conn:
            self._log_connection(conn)
            yield conn

    def _log_connection(self, conn):
        if self._debug_logging:
            srv = conn.server  # the chosen ldap3.Server from the pool

            use_ssl = getattr(srv, "ssl", None)
            if use_ssl is None:
                use_ssl = getattr(srv, "use_ssl", False)

            scheme = "ldaps" if use_ssl else "ldap"
            port = srv.port or (636 if use_ssl else 389)
            pool_strategy = getattr(self._servers, "strategy", None) or getattr(
                self._servers, "pool_strategy", "n/a"
            )

            log.info(
                f"LDAP bound to {scheme}://{srv.host}:{port} "
                f"(pool_strategy={pool_strategy}, start_tls={self._start_tls})"
            )

            # optional: show the authenticated identity
            try:
                who = conn.extend.standard.who_am_i()
                log.info(f"LDAP whoami: {who}")
            except (LDAPException, OSError) as e:
                log.warning(f"LDAP whoami not available: {e!r}")

    def _find_user(self, conn, username):
        query = self._user_filter_tpl.format(username=escape_filter_chars(username))
        for base in self._user_bases:
            if conn.search(
                search_base=base,
                search_filter=query,
                search_scope=SUBTREE,
                attributes=[self._username_attr, self._email_attr],
            ):
                return conn.entries[0] if len(conn.entries) == 1 else None
        return None

    def _groups(self, conn, dn, username):
        if not self._group_base:
            return []
        attr = self._group_member_attr
        if self._direct:
            # Never grant membership based on an unverified login alias.
            member = username if attr.lower() == "memberuid" else dn
            if not member:
                return []
            query = f"({attr}={escape_filter_chars(member)})"
        else:
            query = f"(|({attr}={escape_filter_chars(dn)})({attr}={escape_filter_chars(username)}))"
        if not conn.search(
            search_base=self._group_base, search_filter=query, search_scope=SUBTREE, attributes=["cn"]
        ):
            return []
        if self._direct and conn.result.get("result") != RESULT_SUCCESS:
            return []
        return [str(entry.cn) for entry in conn.entries]

    def _user_data(self, conn, entry, username) -> AuthenticatedUserData:
        attrs = entry.entry_attributes_as_dict

        def first(key):
            value = attrs.get(key)
            return (value[0] if value else None) if isinstance(value, list) else value

        canonical_name = first(self._username_attr)
        return {
            "dn": entry.entry_dn,
            "attrs": attrs,
            "username": canonical_name or username,
            "email": first(self._email_attr),
            "groups": self._groups(conn, entry.entry_dn, canonical_name if self._direct else username),
        }

    def _authenticate_direct(self, username, password) -> AuthenticatedUserData | None:
        """Resolve exactly the bound identity before checking group membership."""
        if not username.strip() or any(ord(char) < 32 for char in username):
            return None
        if self._upn:
            if any(char in username for char in "@\\/=") or username != username.strip():
                return None
            principal = self._bind_template.format(username=username)
            base, scope = self._user_bases[0], SUBTREE
            query = f"(userPrincipalName={escape_filter_chars(principal)})"
        else:
            principal = self._bind_template.format(username=escape_rdn(username))
            base, scope = principal, BASE
            query = "(objectClass=*)"

        # A site filter may further restrict the lookup, never broaden it.
        if self._user_filter_tpl:
            restriction = self._user_filter_tpl.format(username=escape_filter_chars(username))
            query = f"(&{query}{restriction})"
        try:
            with self._connection(principal, password) as conn:
                if not conn.search(
                    search_base=base,
                    search_scope=scope,
                    search_filter=query,
                    attributes=[self._username_attr, self._email_attr],
                    dereference_aliases=DEREF_NEVER,
                    size_limit=2,
                ):
                    return None
                if conn.result.get("result") != RESULT_SUCCESS:
                    return None
                entries = conn.entries
                if len(entries) != 1 or not entries[0].entry_dn:
                    return None
                return self._user_data(conn, entries[0], username)
        except LDAPBindError:
            return None

    def authenticate(self, username: str, password: str) -> AuthenticatedUserData | None:
        """Direct mode never reads service credentials or falls back to search mode."""
        if not username or not password:
            return None
        if self._direct:
            return self._authenticate_direct(username, password)
        with self._service_conn() as svc:
            entry = self._find_user(svc, username)
            if entry is None:
                return None
            try:
                with self._connection(entry.entry_dn, password):
                    pass
            except LDAPBindError:
                return None
            return self._user_data(svc, entry, username)


# -----------------------------
# AuthZ policy helpers
# -----------------------------
class Policy:
    """
    Small helper that translates LDAP groups to a single effective Role and
    exposes convenience predicates.
    """

    def __init__(self):
        # Store as lowercase once; compare on lowercase later.
        self.admin_groups = self._load_group_config("admin_groups")
        self.editor_groups = self._load_group_config("editor_groups")
        self.viewer_groups = self._load_group_config("viewer_groups")
        mapping = json.loads(conf.get("ldap_auth_manager", "team_groups", fallback="{}"))
        if not isinstance(mapping, dict) or any(
            not team
            or not isinstance(groups, list)
            or not all(isinstance(g, str) and g.strip() for g in groups)
            for team, groups in mapping.items()
        ):
            raise ValueError("team_groups must map team names to lists of group names")
        self.team_groups = {team: {g.lower() for g in groups} for team, groups in mapping.items()}
        self.token_groups = self.admin_groups | self.editor_groups | self.viewer_groups
        for groups in self.team_groups.values():
            self.token_groups.update(groups)
        # Default if user matches no configured groups
        self._default_role = Role.NONE  # <— deny by default

    def _load_group_config(self, option: str) -> set[str]:
        """Return the configured group list for ``option`` lowered for easy matching."""
        raw_value = conf.get("ldap_auth_manager", option, fallback="")
        return {group.lower() for group in _csv_to_set(raw_value)}

    def relevant_groups(self, groups: Iterable[str]) -> list[str]:
        return [g for g in groups if g.lower() in self.token_groups]

    def role_for(self, groups: Iterable[str]) -> Role:
        """Return the highest Role allowed by the supplied group memberships."""
        gs = {g.lower() for g in (groups or [])}
        if self.admin_groups and (gs & self.admin_groups):
            return Role.ADMIN
        if self.editor_groups and (gs & self.editor_groups):
            return Role.EDITOR
        if self.viewer_groups and (gs & self.viewer_groups):
            return Role.VIEWER
        # If no mapping found, default to least privilege
        return self._default_role

    def at_least(self, groups: Iterable[str], min_role: Role) -> bool:
        """Return ``True`` if ``groups`` map to a role >= ``min_role``."""
        return self.role_for(groups) >= min_role

    # kept for readability if you want to use them elsewhere
    def is_admin(self, groups: Iterable[str]) -> bool:
        """Return ``True`` when ``groups`` grant administrator privileges."""
        return self.at_least(groups, Role.ADMIN)

    def is_editor(self, groups: Iterable[str]) -> bool:
        """Return ``True`` when ``groups`` grant editor privileges."""
        return self.at_least(groups, Role.EDITOR)

    def is_viewer(self, groups: Iterable[str]) -> bool:
        """Return ``True`` when ``groups`` grant viewer privileges."""
        return self.at_least(groups, Role.VIEWER)


def _csv_to_set(val: str) -> set[str]:
    """Convert a comma separated string into a set of trimmed tokens."""
    return {x.strip() for x in val.split(",") if x.strip()}


# -----------------------------
# LDAP Auth Manager
# -----------------------------
class LdapAuthManager(BaseAuthManager[LdapUser]):
    """LDAP backed implementation of Airflow's :class:`BaseAuthManager`."""

    def __init__(self, context=None):
        """Create the manager with configured LDAP client and authorization policy."""
        super().__init__(context=context)
        self._ldap = LdapClient()
        self._policy = Policy()
        self._debug_logging = conf.getboolean("ldap_auth_manager", "debug_logging", fallback=False)

    @classmethod
    @override
    def _get_token_signer(
        cls, expiration_time_in_seconds: int = conf.getint("api_auth", "jwt_expiration_time")
    ):
        """Issue tokens for the audience that this Airflow worker actually validates."""
        signer = super()._get_token_signer(expiration_time_in_seconds=expiration_time_in_seconds)
        # Older Airflow releases sign with [api] but validate with [api_auth].
        # Keep the validator authoritative and leave Airflow's cached signer untouched.
        expected = cls._get_token_validator().audience
        if isinstance(expected, str) and expected and signer.audience != expected:
            log.warning("Airflow JWT audiences differ. Signing for the API validator's audience.")
            signer = copy(signer)
            signer.audience = expected
        return signer

    # --- Authentication surface ---
    @override
    def get_url_login(self, **kwargs) -> str:
        """Return the login URL including the ``next`` redirect parameter."""
        from airflow.api_fastapi.app import AUTH_MANAGER_FASTAPI_APP_PREFIX

        url = AUTH_MANAGER_FASTAPI_APP_PREFIX + "/login"
        target = kwargs.get("next_url") or kwargs.get("next")
        return url + "?" + urlencode({"next": target}) if target else url

    def get_url_logout(self) -> str:
        from airflow.api_fastapi.app import AUTH_MANAGER_FASTAPI_APP_PREFIX

        return AUTH_MANAGER_FASTAPI_APP_PREFIX + "/logout"

    @override
    def serialize_user(self, user: LdapUser) -> dict:
        return {
            "sub": user.user_id,
            "username": user.username,
            "email": user.email,
            "groups": self._policy.relevant_groups(user.groups),
        }

    @override
    def deserialize_user(self, token: dict) -> LdapUser:
        # BaseAuthManager translates ValueError/KeyError to InvalidTokenError.
        groups = token.get("groups")
        if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
            raise ValueError("Missing or invalid LDAP groups")
        if not isinstance(token["sub"], str) or not token["sub"] or not self._policy.is_viewer(groups):
            raise ValueError("No LDAP access")
        if token.get("username") is not None and not isinstance(token["username"], str):
            raise ValueError("Invalid LDAP username")
        return LdapUser(token["sub"], token.get("username"), token.get("email"), groups)

    def _get_teams(self) -> set[str]:
        return set(self._policy.team_groups)

    def _team_allowed(self, user, team_name):
        if not team_name or self._policy.is_admin(user.groups):
            return True
        allowed = self._policy.team_groups.get(team_name, set())
        return any(g.lower() in allowed for g in user.groups)

    def is_authorized_team(self, *, method, user, details=None) -> bool:
        return bool(
            user
            and details
            and details.name
            and self._team_allowed(user, details.name)
            and self._is_authorized(method=method, user=user)
        )

    # --- Menu filtering ---
    def filter_authorized_menu_items(self, menu_items, *, user: LdapUser):
        """Hide admin-only destinations. Endpoint checks remain authoritative."""
        role = self._policy.role_for(user.groups) if user else Role.NONE
        if role == Role.NONE:
            return []
        return [
            item
            for item in menu_items or []
            if role == Role.ADMIN or item.name not in {"CONFIG", "DAG_BUNDLES"}
        ]

    # --- Authorization surface ---
    def _norm_method(self, method) -> str:
        """Coerce ``method`` (enum or string) into an uppercase HTTP verb."""
        name = getattr(method, "name", None)
        if name:
            return str(name).upper()
        value = getattr(method, "value", None)
        if value is not None:
            return str(value).upper()
        return str(method).upper()

    def _is_authorized(
        self,
        *,
        method: ResourceMethod | str,
        user: LdapUser,
        access_entity: rd.DagAccessEntity | None = None,
    ) -> bool:
        if not user:
            return False
        role = self._policy.role_for(user.groups)
        if self._norm_method(method) == "GET":
            return role >= Role.VIEWER
        entity = getattr(access_entity, "name", access_entity)
        if str(entity).upper() in {"DAG_RUN", "DAGRUN", "RUN"}:
            return role >= Role.EDITOR
        return role == Role.ADMIN

    @override
    def is_authorized_configuration(
        self, *, method: ResourceMethod, user: LdapUser, details: rd.ConfigurationDetails | None = None
    ) -> bool:
        """Restrict configuration reads and writes to administrators."""
        return bool(user and self._policy.is_admin(user.groups))

    @override
    def is_authorized_connection(
        self, *, method: ResourceMethod, user: LdapUser, details: rd.ConnectionDetails | None = None
    ) -> bool:
        """Authorize access to individual connections using the global policy."""
        if not user or not self._team_allowed(user, getattr(details, "team_name", None)):
            return False
        return self._is_authorized(method=method, user=user)

    @override
    def is_authorized_variable(
        self, *, method: ResourceMethod, user: LdapUser, details: rd.VariableDetails | None = None
    ) -> bool:
        """Authorize individual variable operations via the central policy."""
        if not user or not self._team_allowed(user, getattr(details, "team_name", None)):
            return False
        return self._is_authorized(method=method, user=user)

    @override
    def is_authorized_pool(
        self, *, method: ResourceMethod, user: LdapUser, details: rd.PoolDetails | None = None
    ) -> bool:
        """Authorize individual pool operations via the shared policy."""
        if not user or not self._team_allowed(user, getattr(details, "team_name", None)):
            return False
        return self._is_authorized(method=method, user=user)

    @override
    def is_authorized_asset(
        self, *, method: ResourceMethod, user: LdapUser, details: rd.AssetDetails | None = None
    ) -> bool:
        """Authorize asset interactions via the shared policy."""
        return self._is_authorized(method=method, user=user)

    @override
    def is_authorized_asset_alias(
        self, *, method: ResourceMethod, user: LdapUser, details: rd.AssetAliasDetails | None = None
    ) -> bool:
        """Authorize asset alias interactions via the shared policy."""
        return self._is_authorized(method=method, user=user)

    @override
    def is_authorized_backfill(
        self, *, method: ResourceMethod, user: LdapUser, details: rd.BackfillDetails | None = None
    ) -> bool:
        """Require admin access for disruptive backfill operations."""
        # Backfills are disruptive -> admin-only for writes; reads for all
        return self._is_authorized(method=method, user=user)

    @override
    def is_authorized_dag(
        self,
        *,
        method: ResourceMethod,
        user: LdapUser,
        access_entity: rd.DagAccessEntity | None = None,
        details: rd.DagDetails | None = None,
    ) -> bool:
        """Authorize DAG operations, allowing editors to manage DAG runs."""
        # Let editor write only when the operation targets DAG RUNs
        if not user or not self._team_allowed(user, getattr(details, "team_name", None)):
            return False
        return self._is_authorized(method=method, user=user, access_entity=access_entity)

    @override
    def is_authorized_view(self, *, access_view: rd.AccessView, user: LdapUser, team_name=None) -> bool:
        if not user or not self._team_allowed(user, team_name):
            return False
        if access_view.name in {"IMPORT_ERRORS_ALL", "AUDIT_LOGS_ALL", "REPARSE_ALL", "DAG_BUNDLES"}:
            return self._policy.is_admin(user.groups)
        return self._policy.is_viewer(user.groups)

    @override
    def is_authorized_custom_view(
        self, *, method: ResourceMethod | str, resource_name: str, user: LdapUser
    ) -> bool:
        """Authorize arbitrary custom views using the default policy."""
        return self._is_authorized(method=method, user=user)

    # -----------------------------
    # FastAPI extension for login/token/logout
    # -----------------------------
    def get_fastapi_app(self) -> FastAPI | None:
        from airflow.api_fastapi import app as api

        prefix = api.AUTH_MANAGER_FASTAPI_APP_PREFIX
        cookie_path = getattr(api, "get_cookie_path", lambda: "/")()
        router = APIRouter()

        base_dir = Path(__file__).parent
        template_dir = base_dir / "templates"
        static_dir = base_dir / "static"
        jinja_env = Environment(loader=FileSystemLoader(template_dir), autoescape=True)

        instance_name = conf.get("api", "instance_name", fallback="Airflow")
        login_tip = conf.get("ldap_auth_manager", "login_tip", fallback="")
        support_tip = conf.get("ldap_auth_manager", "support_tip", fallback=SUPPORT_TIP)

        jinja_env.globals.update(
            auth_prefix=prefix, instance_name=instance_name, login_tip=login_tip, support_tip=support_tip
        )

        def render(name: str, **ctx) -> HTMLResponse:
            """Render ``name`` with the provided context."""
            tpl = jinja_env.get_template(name)
            return HTMLResponse(tpl.render(**ctx))

        def _sanitize_next(target, request, *, fallback=api.API_ROOT_PATH or "/"):
            if not isinstance(target, str) or "\\" in target or any(ord(c) < 32 for c in target):
                return fallback
            try:
                url = urlsplit(target)
            except ValueError:
                return fallback
            if (url.scheme or url.netloc) and (url.scheme, url.netloc) != (
                request.url.scheme,
                request.url.netloc,
            ):
                return fallback
            if not url.path.startswith("/") or url.path.startswith("//"):
                return fallback
            return url._replace(scheme="", netloc="").geturl()

        @router.get("/login", response_class=HTMLResponse)
        def login_form(next: str = "", error: str | None = None):
            """Serve the HTML login form."""
            return render("ldap_login.html", next=next, error=error)

        @router.post("/token/cli")
        @router.post("/token")
        async def create_token(request: Request):
            """Authenticate the user and return/issue a JWT token."""
            # --- parse input: JSON or form ---
            payload = username = password = next_param = None
            ct = (request.headers.get("content-type") or "").lower()

            if ct.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
                form = await request.form()
                username = form.get("username")
                password = form.get("password")
                next_param = form.get("next")
            else:
                # Try JSON regardless of Content-Type (some clients lie)
                try:
                    payload = await request.json()
                except ValueError:
                    payload = None
                if isinstance(payload, dict):
                    username = payload.get("username")
                    password = payload.get("password")
                    next_param = payload.get("next")

            cli = request.url.path.endswith("/token/cli")
            wants_json = (
                cli or isinstance(payload, dict) or "application/json" in request.headers.get("accept", "")
            )
            if not all(isinstance(value, str) and value for value in (username, password)):
                return JSONResponse({"detail": "username and password are required"}, status_code=422)

            target = _sanitize_next(
                next_param or conf.get("ldap_auth_manager", "post_login_redirect", fallback=""), request
            )

            def reject(message, status):
                if wants_json:
                    return JSONResponse({"detail": message}, status_code=status)
                query = urlencode({"next": target, "error": message})
                return RedirectResponse(url=f"{prefix}/login?{query}", status_code=303)

            try:
                info = await run_in_threadpool(self._ldap.authenticate, username, password)
            except (LDAPException, OSError) as exc:
                log.warning("LDAP directory unavailable (%s)", type(exc).__name__)
                return reject("Directory unavailable", 503)
            if not info:
                return reject("Invalid credentials", 401)

            user = LdapUser(
                user_id=info["dn"],  # type: ignore
                username=info.get("username"),
                email=info.get("email"),
                groups=self._policy.relevant_groups(info.get("groups", [])),
            )

            role = self._policy.role_for(user.groups)
            if self._debug_logging:
                log.info(f"LDAP login: user={user.username} groups={user.groups} role={role.name}")
            if role is Role.NONE:
                return reject("You are not a member of any Airflow access group", 403)

            option = "jwt_cli_expiration_time" if cli else "jwt_expiration_time"
            exp_secs = conf.getint("api_auth", option)
            generate = (
                getattr(self, "generate_api_jwt", self.generate_jwt) if wants_json else self.generate_jwt
            )
            token = generate(user, expiration_time_in_seconds=exp_secs)
            if wants_json:
                return JSONResponse(
                    {
                        "access_token": token,
                        "token_type": "Bearer",
                        "expires_in": exp_secs,
                    }
                )

            resp = RedirectResponse(url=target or "/", status_code=303)
            secure = (request.base_url.scheme == "https") or bool(conf.get("api", "ssl_cert", fallback=""))
            resp.set_cookie(
                COOKIE_NAME_JWT_TOKEN,
                token,
                secure=secure,
                httponly=hasattr(api, "get_cookie_path"),
                samesite="lax",
                path=cookie_path,
                max_age=exp_secs,
            )
            return resp

        @router.get("/logout")
        def logout(request: Request, next: str = ""):
            token = request.cookies.get(COOKIE_NAME_JWT_TOKEN)
            if token and hasattr(self, "revoke_token"):
                self.revoke_token(token)
            target = conf.get("ldap_auth_manager", "logout_redirect", fallback="") or _sanitize_next(
                next, request, fallback=self.get_url_login()
            )
            resp = RedirectResponse(url=target)
            resp.delete_cookie(COOKIE_NAME_JWT_TOKEN, path=cookie_path)
            if cookie_path != "/":
                resp.delete_cookie(COOKIE_NAME_JWT_TOKEN, path="/")
            return resp

        app = FastAPI()
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="auth-static")
        app.include_router(router)
        return app
