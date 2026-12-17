from pathlib import Path

import pytest


def has_linux_toolchain():
    return Path("/usr/bin/clang-18").is_file()


def pytest_collection_modifyitems(config, items):
    if not has_linux_toolchain():
        skip = pytest.mark.skip(reason="requires Linux /usr/bin/clang-18 toolchain")
        for item in items:
            if item.get_closest_marker("linux_toolchain"):
                item.add_marker(skip)
