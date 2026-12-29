"""Verify the release archives against the checkout without importing Airflow."""

import tarfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path


def check_metadata(data, project):
    metadata = BytesParser().parsebytes(data)
    for field in ("name", "version"):
        if metadata[field] != project[field]:
            raise ValueError(f"Unexpected {field}: {metadata[field]}")


def check_files(read, prefix, files):
    for path in files:
        name = prefix + path.as_posix()
        if read(name) != path.read_bytes():
            raise ValueError(f"Unexpected contents of {name}")


def main():
    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    module = project["name"].replace("-", "_")
    stem = f"{module}-{project['version']}"
    wheel = Path(f"dist/{stem}-py3-none-any.whl")
    source = Path(f"dist/{stem}.tar.gz")
    archives = {*Path("dist").glob("*.whl"), *Path("dist").glob("*.tar.gz")}
    if archives != {wheel, source}:
        raise ValueError(f"Expected only {wheel} and {source}. Check dist/ for old releases.")

    package = Path("src") / module
    files = [
        package / "__init__.py",
        package / "provider.py",
        package / "ldap_auth_manager.py",
        package / "templates/ldap_login.html",
        package / "static/style.css",
        package / "static/airflow.svg",
    ]
    with tarfile.open(source) as archive:

        def read(name):
            return archive.extractfile(name).read()

        check_metadata(read(f"{stem}/PKG-INFO"), project)
        docs = [
            Path(name)
            for name in ("README.md", "LICENSE", "CHANGELOG.md", "DEVELOPMENT.md", "COMPATIBILITY.md")
        ]
        check_files(read, f"{stem}/", files + docs)
    with zipfile.ZipFile(wheel) as archive:
        check_metadata(archive.read(f"{stem}.dist-info/METADATA"), project)
        check_files(lambda name: archive.read(name.removeprefix("src/")), "", files)
        check_files(archive.read, f"{stem}.dist-info/licenses/", [Path("LICENSE")])
    print(f"Verified {source} and {wheel}")


if __name__ == "__main__":
    main()
