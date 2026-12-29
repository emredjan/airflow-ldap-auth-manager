"""Direct bind uses the authenticated connection for identity and role lookups."""

from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import jwt
import ldap3
import pytest
from fastapi.testclient import TestClient

from airflow_ldap_auth_manager import ldap_auth_manager as ldap

PREFIX = "AIRFLOW__LDAP_AUTH_MANAGER__"
DN_TEMPLATE = "uid={username},ou=users,dc=test"
UPN_TEMPLATE = "{username}@example.com"
GROUPS = "ou=groups,dc=test"
DN = "uid=alice,ou=users,dc=test"


@pytest.fixture
def direct(monkeypatch):
    monkeypatch.setenv(PREFIX + "BIND_MODE", "direct")
    monkeypatch.setenv(PREFIX + "BIND_DN_TEMPLATE", DN_TEMPLATE)
    monkeypatch.setenv(PREFIX + "GROUP_SEARCH_BASE", GROUPS)
    with patch.object(ldap, "_get_sensitive", side_effect=AssertionError("service credentials accessed")):
        yield


@pytest.mark.parametrize(
    "option,value",
    [
        ("BIND_MODE", "unknown"),
        ("BIND_DN_TEMPLATE", ""),
        ("BIND_DN_TEMPLATE", "uid=constant,dc=test"),
        ("BIND_DN_TEMPLATE", "uid={username},ou={username},dc=test"),
        ("BIND_DN_TEMPLATE", "uid={username.__class__},dc=test"),
        ("BIND_DN_TEMPLATE", "uid={username},broken"),
        ("GROUP_SEARCH_BASE", ""),
    ],
)
def test_invalid_settings(direct, monkeypatch, option, value):
    monkeypatch.setenv(PREFIX + option, value)
    with pytest.raises(ValueError):
        ldap.LdapClient()


@pytest.mark.parametrize("bases", ["", "dc=first;dc=second"])
def test_upn_requires_one_search_base(direct, monkeypatch, bases):
    monkeypatch.setenv(PREFIX + "BIND_DN_TEMPLATE", UPN_TEMPLATE)
    monkeypatch.setenv(PREFIX + "USER_SEARCH_BASE", bases)
    with pytest.raises(ValueError, match="one user_search_base"):
        ldap.LdapClient()


def test_dn_login_through_api(direct, monkeypatch):
    monkeypatch.delenv(PREFIX + "USER_SEARCH_BASE")
    manager = ldap.LdapAuthManager()
    manager._ldap._servers.active = False

    def connection(*args, **kwargs):
        conn = ldap3.Connection(*args, client_strategy=ldap3.MOCK_SYNC, **kwargs)
        for name in ("alice", "bob"):
            conn.strategy.add_entry(
                DN_TEMPLATE.format(username=name),
                {"uid": name, "objectClass": "person", "userPassword": "pw", "mail": name + "@example.com"},
            )
        conn.strategy.add_entry("cn=read," + GROUPS, {"cn": "read", "member": DN})
        return conn

    with patch.object(ldap, "Connection", side_effect=connection) as connect:
        c = TestClient(manager.get_fastapi_app())
        assert c.post("/token", json={"username": "alice", "password": "bad"}).status_code == 401
        assert c.post("/token", json={"username": "bob", "password": "pw"}).status_code == 403
        response = c.post("/token", json={"username": "alice", "password": "pw"})
        assert response.status_code == 200
        claims = jwt.decode(response.json()["access_token"], options={"verify_signature": False})
        assert (claims["sub"], claims["groups"], claims["email"]) == (DN, ["read"], "alice@example.com")
        assert connect.call_count == 3
        assert not manager._ldap._servers.pool_states


@pytest.fixture
def upn(direct, monkeypatch):
    monkeypatch.setenv(PREFIX + "BIND_DN_TEMPLATE", UPN_TEMPLATE)
    monkeypatch.setenv(PREFIX + "START_TLS", "True")
    monkeypatch.setenv(PREFIX + "USERNAME_ATTR", "sAMAccountName")
    return ldap.LdapClient()


def entry():
    return SimpleNamespace(
        entry_dn="cn=Alice (Staff),dc=test", entry_attributes_as_dict={"sAMAccountName": ["asmith"]}
    )


@pytest.mark.parametrize(
    "member,expected",
    [("member", r"(member=cn=Alice \28Staff\29,dc=test)"), ("memberUid", "(memberUid=asmith)")],
)
def test_upn_resolution(direct, monkeypatch, member, expected):
    monkeypatch.setenv(PREFIX + "BIND_DN_TEMPLATE", UPN_TEMPLATE)
    monkeypatch.setenv(PREFIX + "GROUP_MEMBER_ATTR", member)
    monkeypatch.setenv(PREFIX + "USERNAME_ATTR", "sAMAccountName")
    monkeypatch.setenv(PREFIX + "START_TLS", "true")
    monkeypatch.setenv(PREFIX + "USER_SEARCH_FILTER", "(uid={username})")
    client = ldap.LdapClient()
    conn = Mock(result={"result": 0})

    def search(**kwargs):
        conn.entries = [entry()] if kwargs["search_base"] == "dc=test" else [SimpleNamespace(cn="read")]
        return True

    conn.search.side_effect = search
    with patch.object(ldap, "Connection", return_value=conn) as connect:
        info = client.authenticate("a*(x)", "password")
    connect.assert_called_once()
    assert connect.call_args.kwargs["user"] == "a*(x)@example.com"
    assert connect.call_args.kwargs["auto_referrals"] is False
    assert conn.method_calls[:2] == [call.start_tls(), call.bind()]
    assert (
        conn.search.call_args_list[0].kwargs["search_filter"]
        == r"(&(userPrincipalName=a\2a\28x\29@example.com)(uid=a\2a\28x\29))"
    )
    assert conn.search.call_args.kwargs["search_filter"] == expected
    assert info["dn"] == entry().entry_dn and info["username"] == "asmith"
    assert info["groups"] == ["read"]
    conn.unbind.assert_called_once()


def test_escape_dn(direct):
    conn = Mock()
    conn.search.return_value = False
    with patch.object(ldap, "Connection", return_value=conn) as connect:
        assert ldap.LdapClient().authenticate("a,ou=admins", "pw") is None
    principal = r"uid=a\,ou\=admins,ou=users,dc=test"
    assert connect.call_args.kwargs["user"] == principal
    assert conn.search.call_args.kwargs["search_base"] == principal
    assert conn.search.call_args.kwargs["search_scope"] == ldap3.BASE
    conn.unbind.assert_called_once()


@pytest.mark.parametrize("username", ["", " ", "alice@evil.test", "domain\\alice", "a\x00b"])
def test_invalid_upn(upn, username):
    with patch.object(ldap, "Connection") as connect:
        assert upn.authenticate(username, "pw") is None
        assert upn.authenticate("alice", "") is None
        connect.assert_not_called()


@pytest.mark.parametrize("failure", ["tls", "bind", "missing", "ambiguous", "partial", "groups"])
def test_direct_failure_cleanup(upn, failure):
    conn = Mock(result={"result": 4 if failure == "partial" else 0})
    conn.entries = [entry(), entry()] if failure == "ambiguous" else [entry()]
    conn.bind.return_value = failure != "bind"
    conn.start_tls.return_value = failure != "tls"
    conn.search.side_effect = [failure != "missing", ConnectionError("directory offline")]
    with patch.object(ldap, "Connection", return_value=conn) as connect:
        if failure in ("tls", "groups"):
            with pytest.raises(ConnectionError):
                upn.authenticate("alice", "pw")
        else:
            assert upn.authenticate("alice", "pw") is None
        if failure == "tls":
            conn.bind.assert_not_called()
        connect.assert_called_once()
        conn.unbind.assert_called_once()


def test_no_memberuid_fallback_to_login_alias(direct, monkeypatch):
    monkeypatch.setenv(PREFIX + "GROUP_MEMBER_ATTR", "memberUid")
    conn = Mock(result={"result": 0}, entries=[entry()])
    with patch.object(ldap, "Connection", return_value=conn):
        # The entry lacks the configured uid attribute. Never search by the typed alias.
        info = ldap.LdapClient().authenticate("alias", "pw")
    assert info["groups"] == []
    conn.search.assert_called_once()
    conn.unbind.assert_called_once()


def test_partial_group_results_do_not_grant_access(upn):
    conn = Mock(result={"result": 0}, entries=[entry()])

    def search(**kwargs):
        if kwargs["search_base"] == GROUPS:
            conn.entries = [SimpleNamespace(cn="root")]
            conn.result = {"result": 4}
        return True

    conn.search.side_effect = search
    with patch.object(ldap, "Connection", return_value=conn):
        info = upn.authenticate("alice", "pw")
    assert info["groups"] == []
    conn.unbind.assert_called_once()


def test_bind_mode_discovery():
    from airflow.providers_manager import ProvidersManager

    info = ProvidersManager().providers["airflow-ldap-auth-manager"].data
    options = info["config"]["ldap_auth_manager"]["options"]
    assert options["bind_mode"]["default"] == "search"
    assert "{username}" in options["bind_dn_template"]["example"]
