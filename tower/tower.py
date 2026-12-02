#!/usr/bin/env python3
"""SeCute control tower: govern security work on your own systems.

The tower is a governance layer, not an attack tool. It keeps:
  - an asset registry (only assets the owner registered as theirs
    may ever be examined),
  - engagements (written authorization: asset, window, techniques,
    authorizer) — active checks refuse to run without a valid one,
  - a unified findings ledger fed by the harness (SAST and friends)
    and by built-in non-destructive black-box posture checks,
  - a zero-trust posture dashboard rendered as static HTML.

Built-in checks are non-destructive by design: TLS and HTTP
posture observation, and harness scans of registered repositories.
Intrusive work belongs to humans under an engagement; its results
are imported here, not automated here.

Standard library only.
"""
import argparse
import hashlib
import html
import json
import os
import ssl
import subprocess
import sys
import urllib.request
import urllib.error
from datetime import date, datetime, timezone
from urllib.parse import urlsplit

USER_AGENT = "SeCute-tower (authorized posture check)"


# ---------------------------------------------------------------- store

def store_path(base, name):
    return os.path.join(base, name)


def load_json(path, default):
    if not os.path.exists(path):
        return default
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------- assets

def cmd_asset_add(args):
    assets = load_json(store_path(args.base, "assets.json"), [])
    if any(a["id"] == args.id for a in assets):
        print(f"asset {args.id} already exists", file=sys.stderr)
        return 1
    assets.append({
        "id": args.id, "name": args.name, "type": args.type,
        "target": args.target, "owner": args.owner,
        "registered_at": now_iso(),
    })
    save_json(store_path(args.base, "assets.json"), assets)
    print(f"registered asset {args.id} ({args.type}: {args.target})")
    return 0


def cmd_asset_list(args):
    for a in load_json(store_path(args.base, "assets.json"), []):
        print(f"{a['id']}\t{a['type']}\t{a['target']}\towner={a['owner']}")
    return 0


def get_asset(base, asset_id):
    for a in load_json(store_path(base, "assets.json"), []):
        if a["id"] == asset_id:
            return a
    return None


# ---------------------------------------------------------------- engagements

def cmd_engage_add(args):
    if not get_asset(args.base, args.asset):
        print(f"unknown asset: {args.asset} (register it first)",
              file=sys.stderr)
        return 1
    engs = load_json(store_path(args.base, "engagements.json"), [])
    engs.append({
        "id": f"eng-{len(engs) + 1:03d}", "asset": args.asset,
        "techniques": [t.strip() for t in args.techniques.split(",")],
        "from": args.from_date, "to": args.to_date,
        "authorized_by": args.by, "note": args.note or "",
        "created_at": now_iso(),
    })
    save_json(store_path(args.base, "engagements.json"), engs)
    print(f"engagement recorded for {args.asset}: "
          f"{args.from_date}..{args.to_date} [{args.techniques}]")
    return 0


def active_engagement(base, asset_id, technique, on=None):
    """The authorization gate. Returns the engagement covering
    (asset, technique, date) or None. Active work must not proceed
    without one — this is what makes the activity an audit."""
    on = on or date.today().isoformat()
    for e in load_json(store_path(base, "engagements.json"), []):
        if (e["asset"] == asset_id and technique in e["techniques"]
                and e["from"] <= on <= e["to"]):
            return e
    return None


def require_engagement(base, asset_id, technique):
    eng = active_engagement(base, asset_id, technique)
    if eng is None:
        print(f"refused: no active engagement covers asset "
              f"{asset_id} / technique {technique} today. "
              f"Record one with `engage add` first.",
              file=sys.stderr)
    return eng


# ---------------------------------------------------------------- findings

def finding_id(asset, source, check, title):
    raw = f"{asset}|{source}|{check}|{title}".encode()
    return hashlib.sha256(raw).hexdigest()[:12]


def add_findings(base, new_findings):
    path = store_path(base, "findings.json")
    ledger = load_json(path, [])
    known = {f["id"] for f in ledger}
    added = 0
    for f in new_findings:
        if f["id"] not in known:
            ledger.append(f)
            known.add(f["id"])
            added += 1
    save_json(path, ledger)
    return added


def make_finding(asset_id, source, check, severity, title, detail,
                 evidence=""):
    return {
        "id": finding_id(asset_id, source, check, title),
        "asset": asset_id, "source": source, "check": check,
        "severity": severity, "title": title, "detail": detail,
        "evidence": evidence, "found_at": now_iso(), "status": "open",
    }


# ---------------------------------------------------------------- web checks

def http_get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read(65536)
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read(65536) if e.fp else b""
    except Exception:
        return None, {}, b""


def check_web(asset):
    """Non-destructive black-box posture checks for a URL asset.
    Returns (findings, posture) where posture maps check names to
    pass/fail for the zero-trust dashboard."""
    target = asset["target"]
    parts = urlsplit(target)
    findings, posture = [], {}

    def fail(check, severity, title, detail, evidence=""):
        posture[check] = "fail"
        findings.append(make_finding(asset["id"], "tower-web", check,
                                     severity, title, detail, evidence))

    def ok(check):
        posture.setdefault(check, "pass")

    # --- TLS ------------------------------------------------------------
    if parts.scheme == "https":
        host = parts.hostname
        port = parts.port or 443
        try:
            ctx = ssl.create_default_context()
            with ctx.wrap_socket(__import__("socket").create_connection(
                    (host, port), timeout=15), server_hostname=host) as s:
                cert = s.getpeercert()
            ok("tls_valid")
            not_after = datetime.strptime(
                cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
            days = (not_after - datetime.now(timezone.utc)).days
            if days < 30:
                fail("tls_expiry", "medium",
                     "TLS certificate expires soon",
                     f"Certificate expires in {days} day(s).",
                     cert["notAfter"])
            else:
                ok("tls_expiry")
        except Exception as exc:
            fail("tls_valid", "high", "TLS certificate not valid",
                 f"TLS handshake/verification failed: {exc}")
    else:
        fail("tls_valid", "high", "Asset is not served over HTTPS",
             f"Target URL uses scheme {parts.scheme!r}.")

    status, headers, _ = http_get(target)
    if status is None:
        fail("reachable", "high", "Asset did not respond",
             f"No HTTP response from {target}.")
        return findings, posture
    ok("reachable")
    h = {k.lower(): v for k, v in headers.items()}

    if parts.scheme == "https":
        if "strict-transport-security" in h:
            ok("hsts")
        else:
            fail("hsts", "medium", "HSTS header missing",
                 "Strict-Transport-Security is not set; browsers may "
                 "downgrade to plain HTTP.")
        # plain HTTP should redirect to HTTPS
        http_url = f"http://{parts.netloc}{parts.path or '/'}"
        st2, h2, _ = http_get(http_url)
        loc = (h2.get("Location") or "") if h2 else ""
        if st2 in (301, 302, 307, 308) and loc.startswith("https://"):
            ok("http_redirect")
        else:
            fail("http_redirect", "medium",
                 "HTTP does not redirect to HTTPS",
                 f"GET {http_url} returned {st2} without an HTTPS "
                 "redirect.")

    if "content-security-policy" in h:
        ok("csp")
    else:
        fail("csp", "medium", "Content-Security-Policy missing",
             "No CSP header; XSS impact is not contained.")
    if h.get("x-content-type-options", "").lower() == "nosniff":
        ok("content_type_options")
    else:
        fail("content_type_options", "low",
             "X-Content-Type-Options missing or not nosniff",
             "MIME sniffing may turn uploads into active content.")
    if ("x-frame-options" in h
            or "frame-ancestors" in h.get("content-security-policy", "")):
        ok("frame_protection")
    else:
        fail("frame_protection", "low", "Clickjacking protection missing",
             "Neither X-Frame-Options nor CSP frame-ancestors is set.")
    if "referrer-policy" in h:
        ok("referrer_policy")
    else:
        fail("referrer_policy", "low", "Referrer-Policy missing",
             "URLs may leak to third parties via the Referer header.")

    cookies = headers.get_all("Set-Cookie") or []
    weak = [c for c in cookies
            if "secure" not in c.lower() or "httponly" not in c.lower()]
    if cookies and weak:
        fail("cookie_flags", "medium",
             "Cookies missing Secure/HttpOnly flags",
             f"{len(weak)} of {len(cookies)} cookie(s) lack Secure "
             "or HttpOnly.", "; ".join(weak)[:200])
    elif cookies:
        ok("cookie_flags")

    disclosed = [k for k in ("server", "x-powered-by") if k in h]
    if disclosed:
        fail("version_disclosure", "info",
             "Server version information disclosed",
             "Response headers reveal platform details: "
             + ", ".join(f"{k}: {h[k]}" for k in disclosed))
    else:
        ok("version_disclosure")

    st3, _, _ = http_get(
        f"{parts.scheme}://{parts.netloc}/.well-known/security.txt")
    if st3 == 200:
        ok("security_txt")
    else:
        fail("security_txt", "info", "security.txt not published",
             "No /.well-known/security.txt; researchers have no "
             "documented contact route (RFC 9116).")
    return findings, posture


def cmd_check_web(args):
    asset = get_asset(args.base, args.asset)
    if asset is None:
        print(f"unknown asset: {args.asset}", file=sys.stderr)
        return 1
    if asset["type"] != "url":
        print("check-web needs a url asset", file=sys.stderr)
        return 1
    if require_engagement(args.base, args.asset, "blackbox") is None:
        return 2
    findings, posture = check_web(asset)
    added = add_findings(args.base, findings)
    postures = load_json(store_path(args.base, "posture.json"), {})
    postures[args.asset] = {"at": now_iso(), "checks": posture}
    save_json(store_path(args.base, "posture.json"), postures)
    print(f"{args.asset}: {len(findings)} finding(s), {added} new; "
          f"posture: " + ", ".join(
              f"{k}={v}" for k, v in sorted(posture.items())))
    return 0


# ---------------------------------------------------------------- harness runs

def cmd_run(args):
    asset = get_asset(args.base, args.asset)
    if asset is None:
        print(f"unknown asset: {args.asset}", file=sys.stderr)
        return 1
    if require_engagement(args.base, args.asset, "sast") is None:
        return 2
    if asset["type"] != "repo":
        print("run needs a repo asset", file=sys.stderr)
        return 1
    seccheck = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "..", "harness", "seccheck.py")
    out_root = os.path.join(args.base, "runs")
    proc = subprocess.run(
        [sys.executable, seccheck, "run", "--target", asset["target"],
         "--profile", args.profile, "--out", out_root],
        capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"harness run failed (recorded, not hidden): "
              f"{proc.stderr.strip()[-300:]}", file=sys.stderr)
        add_findings(args.base, [make_finding(
            args.asset, "tower", "harness_run", "info",
            f"Harness run ({args.profile}) did not complete",
            proc.stderr.strip()[-300:])])
        return 1
    # newest run directory holds report.json
    runs = sorted(os.listdir(out_root))
    report = os.path.join(out_root, runs[-1], "report.json")
    return import_report(args.base, args.asset, report)


def import_report(base, asset_id, report_path):
    with open(report_path, encoding="utf-8") as f:
        report = json.load(f)
    new = []
    for tool, entry in report.get("tools", {}).items():
        for f in entry.get("findings", []):
            title = (f.get("message") or f.get("rule")
                     or f.get("id") or "finding")
            new.append(make_finding(
                asset_id, f"harness:{tool}", f.get("rule") or tool,
                (f.get("severity") or "info").lower(),
                str(title)[:160],
                json.dumps(f, ensure_ascii=False)[:400],
                f.get("file", "")))
    added = add_findings(base, new)
    print(f"imported {len(new)} finding(s) from {report_path} "
          f"({added} new)")
    return 0


def cmd_import_report(args):
    if get_asset(args.base, args.asset) is None:
        print(f"unknown asset: {args.asset}", file=sys.stderr)
        return 1
    return import_report(args.base, args.asset, args.report)


# ---------------------------------------------------------------- dashboard

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
             "info": 4, "unknown": 5}


def cmd_report(args):
    assets = load_json(store_path(args.base, "assets.json"), [])
    engs = load_json(store_path(args.base, "engagements.json"), [])
    findings = load_json(store_path(args.base, "findings.json"), [])
    postures = load_json(store_path(args.base, "posture.json"), {})
    today = date.today().isoformat()

    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = " / ".join(
        f"{sev}: {counts[sev]}" for sev in sorted(
            counts, key=lambda s: SEV_ORDER.get(s, 9)))

    rows = []
    for f in sorted(findings,
                    key=lambda x: SEV_ORDER.get(x["severity"], 9)):
        rows.append(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td>"
            "<td>{}</td></tr>".format(
                html.escape(f["severity"]), html.escape(f["asset"]),
                html.escape(f["source"]), html.escape(f["title"]),
                html.escape(f["found_at"][:10])))
    asset_rows = []
    for a in assets:
        active = [e for e in engs
                  if e["asset"] == a["id"]
                  and e["from"] <= today <= e["to"]]
        post = postures.get(a["id"], {}).get("checks", {})
        chips = " ".join(
            f"{html.escape(k)}={'✓' if v == 'pass' else '✗'}"
            for k, v in sorted(post.items())) or "not checked yet"
        asset_rows.append(
            f"<tr><td>{html.escape(a['id'])}</td>"
            f"<td>{html.escape(a['type'])}</td>"
            f"<td>{html.escape(a['target'])}</td>"
            f"<td>{len(active)} active</td><td>{chips}</td></tr>")
    body = f"""<h1>Control tower</h1>
<p>Findings: {html.escape(summary) or 'none yet'}</p>
<h2>Assets</h2>
<table border="1" cellspacing="0" cellpadding="4">
<tr><th>id</th><th>type</th><th>target</th><th>engagements</th>
<th>zero-trust posture</th></tr>
{''.join(asset_rows)}
</table>
<h2>Findings</h2>
<table border="1" cellspacing="0" cellpadding="4">
<tr><th>severity</th><th>asset</th><th>source</th><th>title</th>
<th>found</th></tr>
{''.join(rows)}
</table>"""
    site = os.path.join(args.base, "site")
    os.makedirs(site, exist_ok=True)
    page = ("<!DOCTYPE html>\n<html lang=\"en\"><head>"
            "<meta charset=\"utf-8\"><title>Control tower</title>"
            f"</head><body>\n{body}\n</body></html>\n")
    with open(os.path.join(site, "index.html"), "w",
              encoding="utf-8") as f:
        f.write(page)
    print(f"dashboard -> {os.path.join(site, 'index.html')} "
          f"({len(findings)} findings, {len(assets)} assets)")
    return 0


# ---------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", default=os.path.dirname(
        os.path.abspath(__file__)))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("asset")
    a = p.add_subparsers(dest="sub", required=True)
    pp = a.add_parser("add")
    pp.add_argument("--id", required=True)
    pp.add_argument("--name", required=True)
    pp.add_argument("--type", choices=["repo", "url"], required=True)
    pp.add_argument("--target", required=True)
    pp.add_argument("--owner", required=True,
                    help="who attests this asset is theirs to audit")
    pp.set_defaults(fn=cmd_asset_add)
    pp = a.add_parser("list")
    pp.set_defaults(fn=cmd_asset_list)

    p = sub.add_parser("engage")
    a = p.add_subparsers(dest="sub", required=True)
    pp = a.add_parser("add")
    pp.add_argument("--asset", required=True)
    pp.add_argument("--techniques", required=True,
                    help="comma list, e.g. sast,blackbox")
    pp.add_argument("--from", dest="from_date", required=True)
    pp.add_argument("--to", dest="to_date", required=True)
    pp.add_argument("--by", required=True)
    pp.add_argument("--note", default="")
    pp.set_defaults(fn=cmd_engage_add)

    p = sub.add_parser("check-web")
    p.add_argument("asset")
    p.set_defaults(fn=cmd_check_web)

    p = sub.add_parser("run")
    p.add_argument("asset")
    p.add_argument("--profile", default="sast")
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("import-report")
    p.add_argument("asset")
    p.add_argument("report")
    p.set_defaults(fn=cmd_import_report)

    p = sub.add_parser("report")
    p.set_defaults(fn=cmd_report)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
