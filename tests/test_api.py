import os
import tempfile

os.environ["TRIAGE_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.scoring import priority_score, severity_from_cvss  # noqa: E402


def test_severity_mapping():
    assert severity_from_cvss(9.8) == "critical"
    assert severity_from_cvss(7.5) == "high"
    assert severity_from_cvss(5.0) == "medium"
    assert severity_from_cvss(2.1) == "low"


def test_context_raises_priority():
    internal = priority_score(7.5, "medium", False, False)
    exposed = priority_score(7.5, "medium", True, True)
    assert exposed > internal
    assert priority_score(10.0, "high", True, True) == 100.0


def test_api_flow():
    with TestClient(app) as client:
        low = client.post("/findings", json={
            "title": "Outdated jQuery", "component": "intranet-portal", "cvss": 6.1,
        })
        assert low.status_code == 201

        high = client.post("/findings", json={
            "title": "SQL injection in login", "component": "customer-api", "cvss": 9.1,
            "asset_criticality": "high", "internet_facing": True, "exploit_available": True,
        })
        assert high.json()["severity"] == "critical"

        ranked = client.get("/findings").json()
        assert ranked[0]["title"] == "SQL injection in login"

        fixed = client.patch(f"/findings/{high.json()['id']}", json={"status": "fixed"})
        assert fixed.json()["status"] == "fixed"
        assert client.get("/stats").json()["critical"] == 0

        assert client.patch("/findings/9999", json={"status": "fixed"}).status_code == 404


def test_input_validation():
    with TestClient(app) as client:
        bad = client.post("/findings", json={"title": "x", "component": "a", "cvss": 11})
        assert bad.status_code == 422


def test_injection_attempt_is_stored_as_text():
    with TestClient(app) as client:
        payload = "test'); DROP TABLE findings;--"
        r = client.post("/findings", json={"title": payload, "component": "web", "cvss": 3.0})
        assert r.status_code == 201
        assert client.get("/health").json() == {"status": "ok"}
        assert any(f["title"] == payload for f in client.get("/findings").json())
