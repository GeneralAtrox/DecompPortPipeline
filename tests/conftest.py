"""Fixtures shared by every test file."""
from __future__ import annotations

import pytest

from core.stamp import short_temp_dir


@pytest.fixture
def work(request):
    """An empty folder on a short path, removed afterwards."""
    with short_temp_dir(request.node.nodeid) as folder:
        yield folder
