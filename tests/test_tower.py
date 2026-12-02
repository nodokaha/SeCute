"""Control tower tests: the authorization gate above all.

The property that matters: no active check runs against an asset
without a valid engagement covering asset, technique and date —
and black-box checks stay non-destructive observations.
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tower"))

import tower  # noqa: E402


def _seed(base, engagements):
    tower.save_json(os.path.join(base, "assets.json"), [{
        "id": "web1", "name": "svc", "type": "url",
        "target": "http://127.0.0.1:9/", "owner": "me",
        "registered_at": "2026-12-02T00:00:00+00:00"}])
    tower.save_json(os.path.join(base, "engagements.json"), engagements)


def _eng(**kw):
    e = {"id": "eng-001", "asset": "web1", "techniques": ["blackbox"],
         "from": "2026-12-01", "to": "2026-12-31",
         "authorized_by": "me", "note": "", "created_at": ""}
    e.update(kw)
    return e


def test_engagement_window_and_technique(tmp_path):
    base = str(tmp_path)
    _seed(base, [_eng()])
    assert tower.active_engagement(base, "web1", "blackbox",
                                   on="2026-12-02") is not None
    assert tower.active_engagement(base, "web1", "sast",
                                   on="2026-12-02") is None
    assert tower.active_engagement(base, "web1", "blackbox",
                                   on="2027-01-05") is None
    assert tower.active_engagement(base, "other", "blackbox",
                                   on="2026-12-02") is None


def test_check_web_refused_without_engagement(tmp_path):
    base = str(tmp_path)
    _seed(base, [])
    rc = tower.cmd_check_web(SimpleNamespace(base=base, asset="web1"))
    assert rc == 2
    assert not os.path.exists(os.path.join(base, "findings.json"))


class _Stub(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sid=1; Path=/")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def test_check_web_observes_posture(tmp_path):
    server = HTTPServer(("127.0.0.1", 0), _Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        asset = {"id": "web1", "type": "url",
                 "target": f"http://127.0.0.1:{server.server_port}/"}
        findings, posture = tower.check_web(asset)
        checks = {f["check"] for f in findings}
        assert "tls_valid" in checks        # plain HTTP is a finding
        assert "csp" in checks              # no CSP header served
        assert "cookie_flags" in checks     # cookie lacks the flags
        assert posture["reachable"] == "pass"
        sev = {f["check"]: f["severity"] for f in findings}
        assert sev["tls_valid"] == "high"
    finally:
        server.shutdown()


def test_import_report_normalizes_harness_findings(tmp_path):
    base = str(tmp_path)
    _seed(base, [])
    report = {"tools": {"opengrep": {"findings": [
        {"rule": "python.lang.security.audit.eval-detected",
         "severity": "high", "message": "eval used",
         "file": "app.py"}]}}}
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    assert tower.import_report(base, "web1", str(path)) == 0
    ledger = tower.load_json(os.path.join(base, "findings.json"), [])
    assert len(ledger) == 1
    assert ledger[0]["source"] == "harness:opengrep"
    assert ledger[0]["severity"] == "high"
    # importing the same report again adds nothing new
    assert tower.import_report(base, "web1", str(path)) == 0
    assert len(tower.load_json(
        os.path.join(base, "findings.json"), [])) == 1
