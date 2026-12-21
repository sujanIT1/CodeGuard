"""Step 9.2: every route needs a login, so tests get a built-in test login by default.

A test file that wants the REAL login rules (test_auth.py, test_protection.py) opts out with
    pytestmark = pytest.mark.real_auth
"""
from types import SimpleNamespace

import pytest

from app.api.auth import current_user
from app.main import app

TEST_ADMIN = SimpleNamespace(id=0, username="test-admin", role="admin", is_active=True)


@pytest.fixture(autouse=True)
def built_in_test_login(request):  
    if request.node.get_closest_marker("real_auth"):
        yield
        return
    app.dependency_overrides[current_user] = lambda: TEST_ADMIN
    yield
    app.dependency_overrides.pop(current_user, None)