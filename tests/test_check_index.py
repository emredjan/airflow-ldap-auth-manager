import hashlib
from pathlib import Path
from runpy import run_path

import pytest


@pytest.mark.parametrize("index", ["testpypi", "pypi"])
@pytest.mark.parametrize("problem", [None, "hash", "publisher", "yanked", "missing"])
def test_check_index(index, problem, tmp_path, monkeypatch):
    check = run_path(str(Path(__file__).resolve().parents[1] / "scripts/check_index.py"))["check"]
    monkeypatch.chdir(tmp_path)
    Path("dist").mkdir()
    files = []
    for suffix in ("-py3-none-any.whl", ".tar.gz"):
        path = Path(f"dist/airflow_ldap_auth_manager-1.0{suffix}")
        path.write_bytes(path.name.encode())
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        files.append({"filename": path.name, "digests": {"sha256": digest}, "yanked": False})
    if problem == "hash":
        files[0]["digests"]["sha256"] = "wrong"
    if problem == "yanked":
        files[1]["yanked"] = True

    def fake_fetch(url):
        host = "test.pypi.org" if index == "testpypi" else "pypi.org"
        assert url.startswith(f"https://{host}/")
        if url.endswith("/json"):
            return {"urls": files}
        publisher = {
            "kind": "GitHub",
            "repository": "emredjan/airflow-ldap-auth-manager",
            "workflow": "tests.yml",
            "environment": "other" if problem == "publisher" else index,
        }
        return {
            "attestation_bundles": [
                {"publisher": publisher, "attestations": [] if problem == "missing" else [{}]}
            ]
        }

    monkeypatch.setitem(check.__globals__, "fetch", fake_fetch)
    if problem:
        with pytest.raises(ValueError):
            check(index, "1.0")
    else:
        check(index, "1.0")
