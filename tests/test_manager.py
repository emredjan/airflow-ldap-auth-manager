import asyncio
from types import SimpleNamespace
from unittest.mock import Mock, patch

import jwt
import pytest
from airflow.api_fastapi import app
from airflow.utils import db
from fastapi.testclient import TestClient

from airflow_ldap_auth_manager import ldap_auth_manager as ldap

credentials = {"username": "alice", "password": "test"}
viewer = ldap.LdapUser("uid=alice,dc=test", "alice", groups=["READ", "unrelated"])
editor = ldap.LdapUser("editor", groups=["read", "run"])
admin = ldap.LdapUser("admin", groups=["root", "run"])


@pytest.fixture(scope="module")
def manager():
    db.initdb()
    return ldap.LdapAuthManager()


@pytest.fixture(scope="module")
def client(manager):
    application = app.create_app(apps="core")
    with (
        patch.object(
            application.state.auth_manager._ldap,
            "authenticate",
            return_value={"dn": viewer.user_id, "username": "alice", "groups": viewer.groups},
        ),
        TestClient(application, follow_redirects=False) as c,
    ):
        yield c


def test_browser(client, manager):
    assert client.get("/auth/login").status_code == 200
    response = client.post("/auth/token", data={**credentials, "next": "/dags?a=b&c=d"})
    assert response.status_code == 303
    assert response.headers["location"] == "/dags?a=b&c=d"
    token = client.cookies["_token"]
    assert "Max-Age=" in response.headers["set-cookie"]
    if hasattr(app, "get_cookie_path"):
        assert "HttpOnly" in response.headers["set-cookie"]
    if hasattr(manager, "revoke_token"):  # 3.1.0 predates /ui/auth/me
        me = client.get("/ui/auth/me")
        assert me.status_code == 200, me.text[:200]
        assert me.json()["id"] == viewer.user_id
        assert me.json()["username"] == "alice"
    # 3.1.0 UI reads the cookie and sends the JWT as a bearer token.
    headers = {} if hasattr(app, "get_cookie_path") else {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v2/importErrors", headers=headers).status_code == 200
    result = client.get("/api/v2/auth/logout", follow_redirects=False)
    assert result.is_redirect
    if result.headers["location"].endswith("/auth/logout"):
        logout = client.get(result.headers["location"])
        assert logout.headers["location"] == "/auth/login"
        assert client.get(logout.headers["location"]).status_code == 200
    assert "_token" not in client.cookies
    if hasattr(manager, "revoke_token"):
        with pytest.raises(jwt.InvalidTokenError):
            asyncio.run(manager.get_user_from_token(token))


@pytest.mark.parametrize("path", ["/auth/token", "/auth/token/cli"])
def test_api(client, manager, path):
    response = client.post(path, json=credentials)
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["sub"] == viewer.user_id
    assert claims["groups"] == ["READ"]
    assert claims["exp"] - claims["iat"] == response.json()["expires_in"]
    if hasattr(manager, "revoke_token"):
        assert claims["jti"]
    assert client.get("/ui/auth/menus", headers={"Authorization": f"Bearer {token}"}).status_code == 200


@pytest.mark.parametrize("resource", ["connection", "dag", "pool", "variable"])
def test_batch(manager, resource):
    batch = getattr(manager, "batch_is_authorized_" + resource)
    requests = [{"method": "GET", "details": None}]
    assert batch(requests=requests, user=viewer)
    requests.append({"method": "POST", "details": None})
    assert not batch(requests, user=editor)
    assert batch(requests, user=admin)
    if resource == "dag":
        requests[-1]["access_entity"] = ldap.rd.DagAccessEntity.RUN
        assert batch(requests, user=editor)
        assert not batch(requests, user=viewer)


def test_invalid(manager):
    assert editor.get_name() == "editor"
    for token in [
        manager.generate_jwt(viewer, expiration_time_in_seconds=-3600),
        manager.generate_jwt(ldap.LdapUser("unknown")),
        manager.generate_jwt(viewer).rsplit(".", 1)[0] + ".AAAA",
    ]:
        with pytest.raises(jwt.InvalidTokenError):
            asyncio.run(manager.get_user_from_token(token))


@pytest.mark.parametrize("resource", ["connection", "dag", "pool", "variable"])
def test_team(manager, resource):
    member = ldap.LdapUser("alice", groups=["Read", "ENGINEERING"])
    check = getattr(manager, "is_authorized_" + resource)
    details = Mock(team_name="blue")
    assert manager._get_teams() == {"blue"}
    assert check(method="GET", user=member, details=details)
    assert not check(method="GET", user=viewer, details=details)
    assert not check(method="POST", user=member, details=details)
    assert manager.is_authorized_team(method="GET", user=member, details=SimpleNamespace(name="blue"))
    details.team_name = "unmapped"
    assert not check(method="GET", user=member, details=details)
    assert check(method="POST", user=admin, details=details)


def test_views(manager):
    for view in ldap.rd.AccessView:
        restricted = view.name in {"AUDIT_LOGS_ALL", "REPARSE_ALL", "IMPORT_ERRORS_ALL", "DAG_BUNDLES"}
        assert manager.is_authorized_view(access_view=view, user=viewer) == (not restricted)
        assert manager.is_authorized_view(access_view=view, user=admin)
        assert not manager.is_authorized_view(access_view=view, user=viewer, team_name="blue")
    if hasattr(manager, "is_authorized_hitl_task"):
        assert manager.is_authorized_hitl_task(assigned_users={viewer.user_id}, user=viewer)
        assert not manager.is_authorized_hitl_task(assigned_users={"someone"}, user=viewer)


@pytest.mark.parametrize(
    "target", ["//example.org", "https://example.org/", "/\\example.org", "https://testserver//example.org"]
)
def test_redirect(manager, target):
    c = TestClient(manager.get_fastapi_app(), follow_redirects=False, base_url="https://testserver")
    with patch.object(manager._ldap, "authenticate", return_value={"dn": "test", "groups": ["read"]}):
        response = c.post("/token", data={**credentials, "next": target})
    assert response.headers["location"] == "/"
    assert "Secure" in response.headers["set-cookie"]
    assert c.get("/logout", params={"next": target}).headers["location"] == "/auth/login"
    assert "_token" not in c.cookies


def test_reject(manager):
    c = TestClient(manager.get_fastapi_app(), follow_redirects=False)
    assert c.post("/token", json={"username": [], "password": "x"}).status_code == 422
    with patch.object(manager._ldap, "authenticate", return_value=None):
        assert c.post("/token", json=credentials).status_code == 401
        assert c.post("/token", data=credentials).is_redirect
    with patch.object(manager._ldap, "authenticate", return_value={"dn": "test", "groups": []}):
        assert c.post("/token", json=credentials).status_code == 403
    with patch.object(manager._ldap, "authenticate", side_effect=ConnectionError):
        assert c.post("/token", json=credentials).status_code == 503
    assert "_token" not in c.cookies
    assert manager.get_url_login() == "/auth/login"
    assert manager.get_url_login(next_url="/a?b&c") == "/auth/login?next=%2Fa%3Fb%26c"


@pytest.mark.parametrize("failure", ["none", "tls", "user", "missing", "group"])
def test_ldap(monkeypatch, failure):
    monkeypatch.setenv("AIRFLOW__LDAP_AUTH_MANAGER__START_TLS", "True")
    monkeypatch.setenv("AIRFLOW__LDAP_AUTH_MANAGER__GROUP_SEARCH_BASE", "ou=groups,dc=test")
    client = ldap.LdapClient()
    svc, user = Mock(), Mock()
    svc.entries = [Mock(entry_dn="uid=a(b),dc=test", entry_attributes_as_dict={"uid": ["alice"]})]

    def search(**kwargs):
        if kwargs["search_base"] == "ou=groups,dc=test":
            if failure == "group":
                raise ConnectionError
            svc.entries = [Mock(cn="read")]
        return failure != "missing"

    svc.search.side_effect = search
    if failure == "tls":
        user.start_tls.return_value = False
    if failure == "user":
        user.bind.return_value = False
    with patch.object(ldap, "Connection", side_effect=[svc, user]) as connect:
        assert client.authenticate("alice", "") is None
        if failure in {"group", "tls"}:
            with pytest.raises(ConnectionError):
                client.authenticate("a*", "pw")
        else:
            info = client.authenticate("a*", "pw")
            if failure == "none":
                assert info["groups"] == ["read"]
                assert r"uid=a\28b\29" in svc.search.call_args.kwargs["search_filter"]
                assert r"a\2a" in svc.search.call_args.kwargs["search_filter"]
            else:
                assert info is None
        assert r"a\2a" in svc.search.call_args_list[0].kwargs["search_filter"]
        if failure == "tls":
            user.bind.assert_not_called()
        assert connect.call_count == (1 if failure == "missing" else 2)
        for conn in [svc, user][: connect.call_count]:
            conn.start_tls.assert_called_once()
            conn.unbind.assert_called_once()


def test_directory(monkeypatch):
    import ldap3

    monkeypatch.setenv("AIRFLOW__LDAP_AUTH_MANAGER__GROUP_SEARCH_BASE", "ou=groups,dc=test")
    client = ldap.LdapClient()
    client._servers.active = False  # MOCK_SYNC needs no TCP availability probe

    def connection(*args, **kwargs):
        conn = ldap3.Connection(*args, client_strategy=ldap3.MOCK_SYNC, **kwargs)
        conn.strategy.add_entry(viewer.user_id, {"uid": "alice", "userPassword": "pw"})
        conn.strategy.add_entry("cn=read,ou=groups,dc=test", {"cn": "read", "member": viewer.user_id})
        return conn

    with patch.object(ldap, "Connection", connection):
        assert client.authenticate("alice", "bad") is None
        assert client.authenticate("alice", "pw")["groups"] == ["read"]
        assert not client._servers.pool_states


def test_airflow_token_errors(client, manager):
    client.cookies.clear()
    expired = manager.generate_jwt(viewer, expiration_time_in_seconds=-3600)
    unauthorized = manager.generate_jwt(ldap.LdapUser("unknown"))
    for token, expected in [(expired, 401), (unauthorized, 403), ("invalid", 403)]:
        result = client.get("/ui/auth/menus", headers={"Authorization": f"Bearer {token}"})
        assert result.status_code == expected


def test_prefix(manager, monkeypatch):
    monkeypatch.setattr(app, "AUTH_MANAGER_FASTAPI_APP_PREFIX", "/airflow/auth")
    monkeypatch.setattr(app, "API_ROOT_PATH", "/airflow/")
    c = TestClient(manager.get_fastapi_app(), follow_redirects=False)
    assert manager.get_url_login() == "/airflow/auth/login"
    assert manager.get_url_logout() == "/airflow/auth/logout"
    assert 'action="/airflow/auth/token"' in c.get("/login").text
    with patch.object(manager._ldap, "authenticate", return_value={"dn": "test", "groups": ["read"]}):
        result = c.post("/token", data=credentials)
    assert result.headers["location"] == "/airflow/"
    logout = c.get("/logout")
    assert logout.headers["location"] == "/airflow/auth/login"
    if hasattr(app, "get_cookie_path"):
        assert "Path=/airflow/" in result.headers["set-cookie"]
        assert len(logout.headers.get_list("set-cookie")) == 2


@pytest.mark.parametrize(
    ("configured", "expected"), [("", "/signed-out"), ("/", "/"), ("/custom", "/custom")]
)
def test_logout_override(manager, monkeypatch, configured, expected):
    monkeypatch.setenv("AIRFLOW__LDAP_AUTH_MANAGER__LOGOUT_REDIRECT", configured)
    c = TestClient(manager.get_fastapi_app(), follow_redirects=False)
    assert c.get("/logout", params={"next": "/signed-out"}).headers["location"] == expected


def test_variable_import(client, manager):
    client.cookies.clear()
    body = {"actions": [{"action": "create", "entities": [{"key": "ldap_test_import", "value": "example"}]}]}
    for user, status in [(viewer, 403), (admin, 200)]:
        headers = {"Authorization": f"Bearer {manager.generate_jwt(user)}"}
        result = client.patch("/api/v2/variables", json=body, headers=headers)
        assert result.status_code == status, result.text
    assert client.get("/api/v2/variables/ldap_test_import", headers=headers).status_code == 200


@pytest.fixture
def custom_audience(monkeypatch):
    # Airflow caches signer and validator independently across requests.
    def clear_cache():
        ldap.BaseAuthManager._get_token_signer.cache_clear()
        ldap.BaseAuthManager._get_token_validator.cache_clear()

    audience = "urn:airflow.apache.org:api"
    monkeypatch.setenv("AIRFLOW__API_AUTH__JWT_AUDIENCE", audience)
    clear_cache()
    try:
        yield audience
    finally:
        clear_cache()


@pytest.mark.parametrize("legacy", [None, "apache-airflow", "urn:airflow.apache.org:api"])
def test_login_audience(client, custom_audience, monkeypatch, legacy, caplog):
    if legacy:
        monkeypatch.setenv("AIRFLOW__API__JWT_AUDIENCE", legacy)
    client.cookies.clear()
    response = client.post("/auth/token", data=credentials)
    assert response.status_code == 303
    if not hasattr(ldap.BaseAuthManager, "_get_jwt_audience"):
        assert ("Airflow JWT audiences differ" in caplog.text) == (legacy != custom_audience)
    token = client.cookies["_token"]
    dashboard = client.get(response.headers["location"])
    assert dashboard.status_code == 200
    headers = {} if hasattr(app, "get_cookie_path") else {"Authorization": f"Bearer {token}"}
    assert client.get("/ui/config", headers=headers).status_code == 200
    assert client.get("/ui/auth/menus", headers=headers).status_code == 200
    assert client.cookies["_token"] == token
    assert jwt.decode(token, options={"verify_signature": False})["aud"] == custom_audience
    client.cookies.clear()


def test_foreign_audience_rejected(manager, custom_audience):
    token = manager.generate_jwt(viewer)
    claims = jwt.decode(token, options={"verify_signature": False})
    claims["aud"] = "another-service"
    foreign = jwt.encode(
        claims, ldap.conf.get("api_auth", "jwt_secret"), algorithm=jwt.get_unverified_header(token)["alg"]
    )
    with pytest.raises(jwt.InvalidAudienceError):
        asyncio.run(manager.get_user_from_token(foreign))


def test_packaged_login_assets(client):
    page = client.get("/auth/login")
    for filename, media_type in [("style.css", "text/css"), ("airflow.svg", "image/svg+xml")]:
        url = f"/auth/static/{filename}"
        assert url in page.text
        asset = client.get(url)
        assert asset.status_code == 200
        assert asset.headers["content-type"].startswith(media_type)
        assert asset.content


def test_provider_registration(monkeypatch):
    from airflow.providers_manager import ProvidersManager

    from airflow_ldap_auth_manager import LdapAuthManager, __version__
    from airflow_ldap_auth_manager.provider import USER_FILTER

    providers = ProvidersManager()
    data = providers.providers["airflow-ldap-auth-manager"].data
    assert data["versions"] == [__version__]
    assert "airflow_ldap_auth_manager.LdapAuthManager" in providers.auth_managers
    assert LdapAuthManager is ldap.LdapAuthManager
    options = data["config"]["ldap_auth_manager"]["options"]
    for name in ("bind_dn", "bind_password", "bind_dn_secret", "bind_password_secret"):
        assert options[name]["sensitive"] and options[name]["default"] is None
    monkeypatch.delenv("AIRFLOW__LDAP_AUTH_MANAGER__TEAM_GROUPS")
    assert ldap.Policy().team_groups == {}
    assert ldap.LdapClient()._user_filter_tpl == USER_FILTER


@pytest.mark.parametrize("user", [viewer, editor, admin, ldap.LdapUser("unknown")])
def test_config_permissions(manager, user):
    from airflow.api_fastapi.common.types import MenuItem

    for method in ("GET", "POST", "PUT", "DELETE"):
        assert manager.is_authorized_configuration(method=method, user=user) is (user is admin)
    menu = manager.get_authorized_menu_items(user=user)
    assert (MenuItem.CONFIG in menu) is (user is admin)
    if hasattr(MenuItem, "DAG_BUNDLES"):
        assert (MenuItem.DAG_BUNDLES in menu) is (user is admin)
    assert (MenuItem.DAGS in menu) is bool(user.groups)


def test_config_endpoint(client, manager):
    client.cookies.clear()
    headers = {"Authorization": f"Bearer {manager.generate_jwt(viewer)}"}
    assert client.get("/api/v2/config", headers=headers).status_code == 403
    assert client.get("/ui/config", headers=headers).status_code == 200


def test_private_groups_excluded(manager, monkeypatch):
    monkeypatch.setattr(manager, "_debug_logging", True)
    with (
        patch.object(
            manager._ldap,
            "authenticate",
            return_value={"dn": "uid=alice,dc=test", "groups": ["READ", "engineering", "private-division"]},
        ),
        patch.object(ldap.log, "info") as info,
    ):
        response = TestClient(manager.get_fastapi_app()).post("/token", json=credentials)
    assert response.status_code == 200
    assert "private-division" not in str(info.call_args_list)
    assert "READ" in str(info.call_args_list)
    user = asyncio.run(manager.get_user_from_token(response.json()["access_token"]))
    assert user.groups == ["READ", "engineering"]
