"""Step 9 tests: the backend serves the built React dashboard (MOD-07) on the same address.

The dashboard's own tests (React components) run with:  cd frontend  then  npm test
"""
from fastapi.testclient import TestClient

from main import create_app, is_asset_path
from modules.monitor import MonitoringService


class NoDatabase:
    def connect(self):
        from modules.database import DatabaseError
        raise DatabaseError("not needed for this test")

    def close(self):
        pass


def make_client(dashboard_dir):
    app = create_app(db=NoDatabase(), monitor_factory=lambda d, h: MonitoringService(d, h), load_models=False,
                     dashboard_dir=dashboard_dir)
    return TestClient(app)


def test_dashboard_is_served_next_to_the_api(tmp_path):
    (tmp_path / "index.html").write_text("<div id=root>NeuralNova dashboard</div>")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("console.log(1)")
    with make_client(tmp_path) as c:
        assert "NeuralNova dashboard" in c.get("/").text
        assert c.get("/assets/app.js").status_code == 200
        # a new build must reach the browser: index.html is checked again every time
        assert c.get("/").headers["cache-control"] == "no-cache"
        assert c.get("/index.html").headers["cache-control"] == "no-cache"
        assert "immutable" in c.get("/assets/app.js").headers["cache-control"]
        assert c.get("/api/health").json()["status"] == "ok"            # the API still answers
        assert c.get("/docs").status_code == 200
        missing = c.get("/api/does-not-exist")
        assert missing.status_code == 404 and missing.json()["error_code"] == "NOT_FOUND"
        assert c.get("/../main.py").status_code == 404                  # no files outside the folder


def test_without_a_build_only_the_api_runs(tmp_path):
    with make_client(tmp_path / "missing") as c:
        assert c.get("/").status_code == 404
        assert c.get("/api/health").status_code == 200


def test_asset_paths_on_windows_and_linux():
    assert is_asset_path("assets/index-abc.js")
    assert is_asset_path("assets\\index-abc.js")          # Windows separator (found on the laptop)
    assert not is_asset_path("index.html")
    assert not is_asset_path("favicon.svg")
