# Development and releases

Run commands from the repository root. CI uses uv 0.13.9. The project pins Python 3.12 for development and also tests Python 3.13. The commands below work in fish and Bash unless marked otherwise.

## Install uv

Use [Astral's installation instructions](https://docs.astral.sh/uv/getting-started/installation/) or install the same version as CI on Linux or macOS.

```sh
curl -LsSf https://astral.sh/uv/0.13.9/install.sh | sh
```

Open a new shell so the installed binary is on PATH. If needed, add the install directory in fish with `fish_add_path ~/.local/bin`.

```sh
uv --version
git clone https://github.com/emredjan/airflow-ldap-auth-manager.git
cd airflow-ldap-auth-manager
uv python install 3.12
uv sync --locked
uv run --locked airflow version
```

If you already have the checkout, skip cloning. `uv sync --locked` creates or updates `.venv`, installs this package in editable mode with its development tools and fails if the lockfile needs updating. Use a separate environment for a running Airflow deployment. Sync can remove packages outside the project lock. Activation is optional. For an interactive fish shell use `source .venv/bin/activate.fish` and leave with `deactivate`.

## Everyday work

```sh
uv lock --check
uv run --locked ruff format --check src tests scripts
uv run --locked ruff check src tests scripts
uv run --locked pytest -q
uv run --locked pytest -q -k login_audience
uv pip check
```

To apply formatting, omit `--check` from the format command. The tests use temporary Airflow homes and SQLite databases, the core FastAPI application and simulated LDAP. They do not require production credentials. Before release, also check TLS, role mappings, session expiry, login and logout, and repeated binds against a staging directory.

### Manage dependencies

- Use `uv add PACKAGE` for runtime dependencies, `uv add --group test PACKAGE` for tests and `uv add --dev PACKAGE` for other developer tools. Remove with `uv remove` and the corresponding group option.
- After editing `pyproject.toml` directly, run `uv lock` and `uv sync --locked`. For a targeted update use `uv lock --upgrade-package apache-airflow`, then sync and retest.
- Commit `pyproject.toml` and `uv.lock` together. Library consumers resolve the published dependency ranges. The lockfile describes the checkout's development environment.
- To update uv itself, review the workflow version and the compatible `uv_build` range in `pyproject.toml` together. Check a fresh installation and both archives.

## Build and inspect

Use a clean checkout or move old release files out of `dist/` first.

```sh
uv build
uv run --locked python scripts/check_dist.py
uvx twine check --strict dist/*.whl dist/*.tar.gz
```

By default uv builds the source archive first and builds the wheel from that archive. The check compares metadata and file contents to the checkout and rejects extra distribution archives. Twine checks the package descriptions locally. It does not upload files or verify repository credentials.

The `uv_build` backend includes the package tree under `src/airflow_ldap_auth_manager/`, including the HTML template, CSS and SVG. Keep new runtime files under that tree. Add required files to `scripts/check_dist.py` and exercise their installed paths in tests. Use `source-include` for additional source-only material. The license belongs in both archives. To exercise the isolated backend used by other build frontends, run `uv build --force-pep517`.

## Test a specific Airflow version

Build first. The compatibility matrix installs the wheel into a separate environment to avoid changing the locked Airflow version. For example, on Linux or macOS:

```sh
uv python install 3.13
uv venv --python 3.13 .venv-318
uv pip install --python .venv-318/bin/python --group test -c tests/constraints-3.1.8.txt "apache-airflow==3.1.8" dist/*.whl
uv pip check --python .venv-318/bin/python
.venv-318/bin/python -m pytest -q
```

Use a fresh environment for each version. For 3.1.0 select Python 3.12 and `tests/constraints-3.1.0.txt`. For 3.2.1, 3.3.2 and 3.4.1 use Python 3.12 and omit `-c` and its filename. Invoke the environment's Python directly so a project sync cannot replace the wheel or change Airflow versions.

## Prepare a release

1. Start from an up-to-date branch. Check the current version with `uv version --short`. For a future release use `uv version --bump patch`, `uv version --bump minor` or `uv version X.Y.Z`. The package reads its installed version from metadata.
2. Update [CHANGELOG.md](CHANGELOG.md), migration notes and compatibility information. Review the project and lockfile diffs.
3. Run the tests, build, archive checks and Twine checks above. Review the wheel in a separate environment. Merge the reviewed changes and confirm the intended commit on `main`.
4. Choose one publishing method below. PyPI does not allow reusing uploaded filenames. Verify the version and both files on the selected repository. After the production [PyPI](https://pypi.org/project/airflow-ldap-auth-manager/) release, tag the published commit and record the release notes.

### GitHub builds and provenance

Open **Actions → Airflow compatibility → Run workflow** and select `main`. Every run builds the wheel and source archive once with uv and tests the installed wheel across the Airflow matrix.

| Goal | `attest_build` | `target` | `publish_version` |
| --- | --- | --- | --- |
| Build and test | Off | none | Blank |
| GitHub provenance only | On | none | Blank |
| Stage on TestPyPI | Either | testpypi | Exact project version |
| Promote to PyPI | Either | pypi | Same version |

Pushes and pull requests never sign or publish. For a build without publication, download the **distributions** artifact from the run. To verify GitHub provenance, extract the attested artifact and run these commands in the directory containing the two files.

```sh
gh attestation verify *.whl --repo emredjan/airflow-ldap-auth-manager
gh attestation verify *.tar.gz --repo emredjan/airflow-ldap-auth-manager
```

### Publishing to PyPI from GitHub

One-time setup for a maintainer:

1. Create separate GitHub environments named `testpypi` and `pypi`. Restrict both to `main` and configure reviewers if available.
2. On each index configure a GitHub Trusted Publisher for owner `emredjan`, repository `airflow-ldap-auth-manager`, workflow `tests.yml`. Use environment `testpypi` on [TestPyPI](https://test.pypi.org/) and `pypi` on [PyPI](https://pypi.org/). For a new project use a [pending publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/).

Run `testpypi` first. Wait for verification to pass and review both files. Then dispatch `pypi` separately from the same commit on main. Each run builds, tests and attests independently. Production checks the rebuilt archives against the TestPyPI SHA-256 hashes and expected publisher metadata before upload. A mismatch blocks publication. Investigate any differences before retrying.

The official PyPA action uses short-lived credentials and attaches a [PEP 740 publication attestation](https://docs.pypi.org/attestations/producing-attestations/) to each upload. Both indexes are checked after publication. Review **Provenance** on each file for the expected commit.

PyPI accepts attestations only at upload time. A later GitHub build cannot add them to existing files. Local Twine uploads below do not produce these attestations. Choose GitHub publishing for future releases that need PyPI provenance.

### Local publishing with Twine and an existing `~/.pypirc`

Build and check the release commit using [Build and inspect](#build-and-inspect). `uvx` runs Twine in an isolated environment. Twine reads `~/.pypirc` by default, so you can reuse your repository URLs and credentials without defining uv indexes or adding Twine to the project.

**Each command uploads both archives. Run only the command for your intended destination.** Replace the example alias after `-r` with the exact section name from your file, without brackets. For example, use `-r pypi` if production is named `[pypi]`.

Development (`[pypi-dev]`)

```sh
uvx twine upload -r pypi-dev dist/*.whl dist/*.tar.gz
```

Local mirror (`[pypimirror]`)

```sh
uvx twine upload -r pypimirror dist/*.whl dist/*.tar.gz
```

Production (`[pypi-prod]`)

```sh
uvx twine upload -r pypi-prod dist/*.whl dist/*.tar.gz
```

For a different config file, add `--config-file /path/to/.pypirc` after `upload`. Keep credentials out of Git and restrict access to the file (`chmod 600 ~/.pypirc` on Linux or macOS). If an upload is interrupted, compare the remote files and hashes with your local archives before retrying.
