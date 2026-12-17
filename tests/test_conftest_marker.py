import importlib.util
from pathlib import Path

import pytest


def _load_conftest():
    path = Path(__file__).with_name("conftest.py")
    spec = importlib.util.spec_from_file_location("local_test_conftest", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeItem:
    def __init__(self, marked):
        self.marked = marked
        self.added = []

    def get_closest_marker(self, name):
        if name == "linux_toolchain" and self.marked:
            return pytest.mark.linux_toolchain
        return next((mark for mark in self.added if mark.name == name), None)

    def add_marker(self, mark):
        self.added.append(mark)


@pytest.mark.linux_toolchain
def test_linux_toolchain_marker_is_registered():
    assert _load_conftest().has_linux_toolchain() is True


def test_conftest_skips_only_marked_items_when_toolchain_absent(monkeypatch):
    conftest = _load_conftest()
    monkeypatch.setattr(conftest, "has_linux_toolchain", lambda: False)
    marked, plain = FakeItem(True), FakeItem(False)
    conftest.pytest_collection_modifyitems(object(), [marked, plain])
    assert marked.get_closest_marker("skip") is not None
    assert plain.get_closest_marker("skip") is None


def test_conftest_skips_nothing_when_toolchain_present(monkeypatch):
    conftest = _load_conftest()
    monkeypatch.setattr(conftest, "has_linux_toolchain", lambda: True)
    marked, plain = FakeItem(True), FakeItem(False)
    conftest.pytest_collection_modifyitems(object(), [marked, plain])
    assert marked.get_closest_marker("skip") is None
    assert plain.get_closest_marker("skip") is None
