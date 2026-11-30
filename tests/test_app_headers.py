from nexguard import app as app_mod


def test_group_events_merges_consecutive_digits():
    rows = [
        {"ts": "2026-11-30 01:00:00", "module": "tuzak", "level": "warning", "message": "10 deneme"},
        {"ts": "2026-11-30 01:01:00", "module": "tuzak", "level": "warning", "message": "25 deneme"},
        {"ts": "2026-11-30 01:02:00", "module": "ddos", "level": "info", "message": "normal"},
    ]
    grouped = app_mod.group_events(rows, limit=8)
    assert len(grouped) == 2
    assert grouped[0]["count"] == 2 and grouped[1]["count"] == 1


def test_security_headers_and_unauthenticated_redirect(env):
    client, _ = env
    login = client.get("/login")
    assert login.status_code == 200
    assert login.headers["X-Frame-Options"] == "DENY"
    assert login.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in login.headers["Content-Security-Policy"]

    root = client.get("/")
    assert root.status_code in (302, 303, 307)
    assert "/login" in root.headers["location"]


def test_healthz_healthy_and_security_headers(env):
    client, _ = env
    res = client.get("/healthz")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert "version" in data
    assert res.headers["Cache-Control"] == "no-store"
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"


def test_healthz_db_failure(env, monkeypatch):
    client, _ = env
    from contextlib import contextmanager
    from nexguard import db

    @contextmanager
    def broken_session():
        raise RuntimeError("DB connection failure")
        yield

    monkeypatch.setattr(db, "session", broken_session)
    res = client.get("/healthz")
    assert res.status_code == 503
    assert res.json() == {"status": "error"}
    assert res.headers["Cache-Control"] == "no-store"

