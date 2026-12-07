import os
import sys
from pathlib import Path

# Tests use a throwaway SQLite database, never your real PostgreSQL one.
# This must be set before anything imports backend.database.
TEST_DB = Path(__file__).resolve().parent / "test_adlab.db"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB}"

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest


@pytest.fixture(autouse=True)
def signed_in_admin(request):
    """
    Existing API tests act as a signed-in admin. Tests marked
    @pytest.mark.real_auth exercise the real token checks instead.
    """
    from backend.auth import require_user
    from backend.main import app

    if request.node.get_closest_marker("real_auth"):
        app.dependency_overrides.clear()
        yield
        return

    app.dependency_overrides[require_user] = lambda: {"username": "test-admin", "role": "Admin"}
    yield
    app.dependency_overrides.clear()


def pytest_configure(config):
    config.addinivalue_line("markers", "real_auth: run with real authentication (no override)")
