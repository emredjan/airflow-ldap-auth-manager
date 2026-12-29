"""Check both distribution hashes and index-reported Trusted Publisher metadata."""

import hashlib
import json
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen


def fetch(url):
    with urlopen(url, timeout=15) as response:
        return json.load(response)


def check(index, version):
    host = {"testpypi": "test.pypi.org", "pypi": "pypi.org"}[index]
    project = "airflow-ldap-auth-manager"
    stem = f"airflow_ldap_auth_manager-{version}"
    files = [Path(f"dist/{stem}{suffix}") for suffix in ("-py3-none-any.whl", ".tar.gz")]
    expected = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    release = fetch(f"https://{host}/pypi/{project}/{version}/json")
    actual = {f["filename"]: f["digests"]["sha256"] for f in release["urls"] if not f["yanked"]}
    if expected != actual:
        raise ValueError(f"{host} distributions differ from the build")
    for filename, digest in expected.items():
        data = fetch(f"https://{host}/integrity/{project}/{version}/{filename}/provenance")
        publisher = {
            "kind": "GitHub",
            "repository": "emredjan/airflow-ldap-auth-manager",
            "workflow": "tests.yml",
            "environment": index,
        }
        if not any(
            publisher.items() <= b["publisher"].items() and b["attestations"]
            for b in data["attestation_bundles"]
        ):
            raise ValueError(f"Missing expected publisher for {filename}")
        print(host, filename, digest, "publisher metadata confirmed")


if __name__ == "__main__":
    for attempt in range(12):
        try:
            check(*sys.argv[1:])
            break
        except (URLError, TimeoutError, ValueError):
            if attempt == 11:
                raise
            time.sleep(5)
