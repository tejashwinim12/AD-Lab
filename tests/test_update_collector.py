from backend.collectors.update_collector import collect_update_status


def test_update_collector():
    data = collect_update_status()

    assert "status" in data
    assert "hotfix_id" in data
    assert "installed_on" in data

    assert data["status"] in ["Available", "Unknown"]