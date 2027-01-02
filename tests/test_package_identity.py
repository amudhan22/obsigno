import importlib.metadata


def test_obsigno_distribution_and_import_namespace_match():
    package = __import__("obsigno")

    assert package.__version__ == "0.4.0"
    # One version everywhere: the import, the installed metadata and the API.
    assert importlib.metadata.version("obsigno") == package.__version__
    assert importlib.metadata.metadata("obsigno")["Name"] == "obsigno"


def test_only_obsigno_console_scripts_are_published():
    scripts = {
        entry.name
        for entry in importlib.metadata.distribution("obsigno").entry_points
        if entry.group == "console_scripts"
    }

    assert scripts == {
        "obsigno-dashboard",
        "obsigno-demo-data",
        "obsigno-demo-proxy",
        "obsigno-evidence",
        "obsigno-identity",
        "obsigno-mcp",
        "obsigno-verify",
    }
    assert not any(name.startswith("ledgergate-") for name in scripts)
