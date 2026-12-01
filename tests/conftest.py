import pytest


@pytest.fixture(autouse=True)
def no_local_asvs_catalog(monkeypatch, tmp_path_factory):
    """Keep tests independent of a downloaded data/asvs catalog; ASVS tests opt in explicitly."""
    monkeypatch.setattr("reviewer.asvs.ASVS_FILE", tmp_path_factory.mktemp("noasvs") / "asvs.json")


@pytest.fixture(autouse=True)
def no_hypothesis_engine_by_default(monkeypatch):
    """The hypothesis engine makes many model calls; tests that exercise it opt in."""
    monkeypatch.setattr("reviewer.pipeline.HYPOTHESIS_ENABLED", False)
