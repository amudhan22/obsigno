from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]


def test_public_package_has_real_license_and_project_links():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]

    assert license_text.startswith("Apache License\nVersion 2.0, January 2004")
    assert metadata["license"] == {"file": "LICENSE"}
    assert metadata["urls"] == {
        "Homepage": "https://github.com/amudhan22/obsigno",
        "Repository": "https://github.com/amudhan22/obsigno",
        "Issues": "https://github.com/amudhan22/obsigno/issues",
        "Documentation": "https://github.com/amudhan22/obsigno#readme",
    }


def test_release_workflow_uses_oidc_without_a_pypi_secret():
    workflow = (ROOT / ".github" / "workflows" / "publish-pypi.yml").read_text(
        encoding="utf-8"
    )

    assert "types: [published]" in workflow
    assert "environment: pypi" in workflow
    assert "id-token: write" in workflow
    assert "pypa/gh-action-pypi-publish@release/v1" in workflow
    assert "password:" not in workflow
    assert "PYPI_API_TOKEN" not in workflow


def test_ci_checks_all_supported_python_versions_and_distribution():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    for version in ('"3.10"', '"3.11"', '"3.12"'):
        assert version in workflow
    assert "uv build" in workflow
    assert "twine check dist/*" in workflow
    assert "obsigno-mcp --help" in workflow
