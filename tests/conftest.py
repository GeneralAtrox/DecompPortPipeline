"""Fixtures shared by every test file."""
from __future__ import annotations

import pytest

from core.run_scope import TEMP_SCOPE, own_key
from core.stamp import short_temp_dir


@pytest.fixture(scope="session", autouse=True)
def temp_scope():
    """Keep all short paths, including the same test in two checkouts, separate per process."""
    with pytest.MonkeyPatch.context() as env:
        env.setenv(TEMP_SCOPE, own_key("pytest"))
        yield


@pytest.fixture
def work(request):
    """An empty folder on a short path, removed afterwards."""
    with short_temp_dir(request.node.nodeid) as folder:
        yield folder
