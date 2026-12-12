"""`bountyproof recon`: scope inside the module, the surface mapped to class cards, the manifest."""

from __future__ import annotations

import json
import os
import shlex
import stat
import sys
from pathlib import Path

import pytest
from conftest import needs_node
from recon_site import FAKE_AWS_KEY, Site

from bountyproof import cli, recon, recon_map, scope
from bountyproof.recon_http import Client, OutOfScope, Response

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "reference" / "classes" / "_index.md"
SCHEMA = ROOT / "src" / "bountyproof" / "recon_manifest.schema.json"

SCOPE = {
    "inScope": ["127.0.0.1"],
    "uaTag": "bp-test",
    "requiredHeaders": ["X-Bug-Bounty: tester"],
    "requireConfirm": False,
}


@pytest.fixture
def site():
    with Site() as s:
        yield s


@pytest.fixture
def ws(make_ws):
    return make_ws(**SCOPE)


def _client(ws: Path, **kw) -> Client:
    return Client(ws, rate=0, **kw)


def _run(ws: Path, site: Site, **kw):
    kw.setdefault("use_tools", False)
    return recon.run(ws, [site.base + "/"], client=_client(ws), log=lambda m: None, **kw)


# -- the client: scope before anything is sent ---------------------------------------------------


def test_client_sends_ua_tag_and_required_headers_on_every_request(ws, site):
    _run(ws, site)
    assert site.requests
    for r in site.requests:
        headers = {k.lower(): v for k, v in r["headers"].items()}
        assert "bp-test" in headers["user-agent"]
        assert headers["x-bug-bounty"] == "tester"
        assert r["method"] in ("GET", "HEAD")


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example/",
        "http://localhost:9/",  # allowed for the guard's helpers, but not the target
        "http://\uff45vil.example/",  # full-width: a host the guard can't read exactly
        "http://127.0.0.1@evil.example/",
        "http://evil.example#@127.0.0.1/",
        "file:///etc/passwd",
        "ftp://127.0.0.1/",
    ],
)
def test_client_refuses_without_sending(ws, site, url):
    c = _client(ws)
    with pytest.raises(OutOfScope):
        c.get(url)
    assert c.sent == 0 and not site.requests


def test_out_of_scope_wins_over_in_scope(make_ws, site):
    ws = make_ws(**{**SCOPE, "outOfScope": ["127.0.0.1"]})
    assert "OUT OF SCOPE" in _client(ws).why_not(site.base)


def test_client_is_read_only_by_default(ws, site):
    with pytest.raises(OutOfScope, match="read-only"):
        _client(ws).request("POST", site.base + "/login", data=b"a=1")
    assert not site.requests


def test_unconfirmed_scope_blocks_everything(make_ws):
    ws = make_ws(**{**SCOPE, "requireConfirm": True})
    with pytest.raises(scope.ScopeError, match="confirm"):
        _client(ws)


@pytest.mark.parametrize(
    ("fields", "match"),
    [
        ({"inScope": ["*.com"]}, "enforced"),
        ({"inScope": []}, "inScope"),
        ({"requiredHeaders": ["a note"]}, "Name: value"),
    ],
)
def test_invalid_or_empty_scope_blocks_everything(make_ws, fields, match):
    with pytest.raises(scope.ScopeError, match=match):
        _client(make_ws(**{**SCOPE, **fields}))


def test_redirect_out_of_scope_is_not_followed(ws, site):
    c = _client(ws)
    resp, visited, refused = c.follow(site.base + "/out")
    assert resp.status == 302 and visited == [site.base + "/out"]
    assert "evil.example" in refused
    assert site.paths() == ["/out"]


def test_redirect_to_an_unreadable_host_is_not_followed(ws, site):
    resp, _, refused = _client(ws).follow(site.base + "/idn")
    assert resp.status == 302 and "can't tell which host" in refused


def test_redirect_in_scope_is_followed(ws, site):
    resp, visited, refused = _client(ws).follow(site.base + "/hop")
    assert resp.status == 200 and refused is None and visited[-1] == site.base + "/"


def test_rate_limit_spaces_requests(ws, site):
    waits = []
    c = Client(ws, rate=4, sleep=waits.append, clock=lambda: 0.0)
    for _ in range(3):
        c.get(site.base + "/robots.txt")
    assert waits == [0.25, 0.25]


def test_budget_caps_requests(ws, site):
    c = Client(ws, rate=0, budget=2)
    c.get(site.base + "/")
    c.get(site.base + "/robots.txt")
    with pytest.raises(OutOfScope, match="budget"):
        c.get(site.base + "/")
    assert len(site.requests) == 2


def test_egress_is_logged(ws, site):
    _client(ws, tool="bountyproof recon").get(site.base + "/robots.txt?token=abc")
    lines = (ws / "notes" / "egress-log.jsonl").read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[-1])
    assert entry["tool"] == "bountyproof recon" and entry["status"] == 200
    assert "abc" not in entry["url"]


# -- the recon -----------------------------------------------------------------------------------


def test_recon_maps_the_surface_to_cards(ws, site):
    res, items, surface, mf = _run(ws, site)
    by_url = {(i.method, i.url.replace(site.base, "")): i for i in items}
    assert "idor" in by_url[("GET", "/api/v1/orders")].cards
    assert "order_id" in by_url[("GET", "/api/v1/orders")].params
    assert "idor" in by_url[("GET", "/api/users")].cards or "idor" in by_url[("GET", "/profile")].cards
    assert "open-redirect" in by_url[("GET", "/redirect")].cards
    assert "race-condition" in by_url[("GET", "/api/coupons/redeem")].cards
    assert "graphql" in by_url[("GET", "/graphql")].cards
    assert by_url[("POST", "/login")].params == {"email": "form", "password": "form"}
    assert ("GET", "/api/files/{id}") in by_url
    assert "source-leak" in by_url[("GET", "/static/main.abc123.js.map")].cards
    stack = {c for t in res.targets for c in t.stack}
    assert {"nodejs", "spa-api"} <= stack


def test_recon_reads_the_api_description(ws, site):
    _, items, _, _ = _run(ws, site)
    found = {(i.method, i.url.replace(site.base, "")): i for i in items}
    assert ("GET", "/api/Products/{id}") in found
    assert set(found[("POST", "/b2b/v2/orders")].params) == {"orderLinesData", "cid"}


def test_recon_never_requests_hosts_it_finds(ws, site):
    res, items, _, _ = _run(ws, site)
    seen = set(res.out_of_scope)
    assert {"cdn.thirdparty.example", "api.partner.example", "localhost", "xn--80ak6aa92e.com"} <= seen
    assert any("vil.example" in h for h in seen)  # the full-width host, reported, never canonicalised
    assert all(i.url.startswith(site.base) for i in items)
    # and the scope file is untouched: recon never widens the scope
    data = json.loads((ws / "notes" / "scope.json").read_text(encoding="utf-8"))
    assert data["inScope"] == ["127.0.0.1"]


def test_recon_masks_secrets(ws, site):
    res, _, surface, mf = _run(ws, site)
    assert [s["type"] for s in res.secrets] == ["AWS access key ID"]
    for path in (surface, mf):
        text = path.read_text(encoding="utf-8")
        assert FAKE_AWS_KEY not in text
        assert FAKE_AWS_KEY[:4] + "…" in text


def test_recon_probe_skips_risky_paths(ws, site):
    _run(ws, site, probe=50)
    assert "/logout" not in site.paths()
    assert all(r["method"] in ("GET", "HEAD") for r in site.requests)


def test_recon_probe_records_status_and_demotes_dead_endpoints(ws, site):
    _, items, _, _ = _run(ws, site, probe=50)
    dead = [i for i in items if i.status == 404]
    assert dead and all(i.priority != "HIGH" for i in dead)


def test_first_request_passes_the_guard_rules(ws, site):
    _, items, _, _ = _run(ws, site)
    for i in items:
        cmd = recon.first_request(i, "Mozilla/5.0 (compatible; bountyproof) bp-test", {"X-Bug-Bounty": "tester"})
        assert cmd.startswith("curl -sS -i -g -A ") and "bp-test" in cmd and "X-Bug-Bounty: tester" in cmd
        assert " -X " not in cmd and " -d " not in cmd and " -L" not in cmd


def test_attack_surface_block_keeps_the_agents_notes(ws, site):
    path = ws / "notes" / "attack-surface.md"
    _run(ws, site)
    first = path.read_text(encoding="utf-8")
    assert recon.START in first and "## Judgement" in first and "TO FILL IN PHASE 1" not in first.split(recon.END)[0]
    path.write_text(first.replace("TO FILL IN PHASE 1", "Login is the weak point."), encoding="utf-8")
    _run(ws, site)
    second = path.read_text(encoding="utf-8")
    assert second.count(recon.START) == 1 and "Login is the weak point." in second
    assert "### By card" in second and "[idor](../reference/classes/idor.md)" in second


def test_manifest_matches_its_schema(ws, site):
    _, _, _, mf = _run(ws, site, probe=10)
    data = json.loads(mf.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    errors = list(_validate(data, schema, "$"))
    assert not errors, errors[:5]
    assert data["surface"] and data["surface"][0]["id"] == "S-001"


def test_default_seeds_are_exact_in_scope_hosts(make_ws):
    ws = make_ws(**{**SCOPE, "inScope": ["app.acme.test", "*.api.acme.test", "10.0.0.0/8"]})
    assert recon.default_seeds(ws) == ["https://app.acme.test/"]


def test_cli_recon(ws, site, monkeypatch, capsys):
    monkeypatch.chdir(ws)
    assert cli.main(["recon", site.base + "/", "--no-tools", "--probe", "5", "--rate", "0"]) == 0
    out = capsys.readouterr().out
    assert "surface items" in out and "notes/recon-manifest.json" in out.replace("\\", "/")


def test_cli_recon_refuses_out_of_scope_seed(ws, site, monkeypatch, capsys):
    monkeypatch.chdir(ws)
    assert cli.main(["recon", "http://evil.example/", "--no-tools", "--rate", "0"]) == 0
    surface = (ws / "notes" / "attack-surface.md").read_text(encoding="utf-8")
    assert "not requested" in surface and not site.requests


# -- gau and katana ------------------------------------------------------------------------------


def _fake_tool(folder: Path, name: str, lines: list[str], argv_log: Path) -> None:
    script = folder / f"{name}_impl.py"
    script.write_text(
        "import sys, json\n"
        f"open({str(argv_log)!r}, 'a').write(json.dumps([{name!r}] + sys.argv[1:]) + '\\n')\n"
        f"print({chr(10).join(lines)!r})\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        (folder / f"{name}.cmd").write_text(f'@"{sys.executable}" "{script}" %*\n', encoding="utf-8")
    else:
        exe = folder / name
        exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        exe.chmod(exe.stat().st_mode | stat.S_IEXEC)


def test_gau_and_katana_results_are_scope_filtered(ws, site, tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    argv_log = tmp_path / "argv.jsonl"
    _fake_tool(bin_dir, "gau", [f"{site.base}/old/report?invoice_id=7", "https://other.example/x?id=1"], argv_log)
    _fake_tool(bin_dir, "katana", [f"{site.base}/crawl/page?next=/home", "http://localhost:9/x?y=1"], argv_log)
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))
    res, items, _, _ = _run(ws, site, use_tools=True)
    urls = {i.url.replace(site.base, ""): i for i in items}
    assert "invoice_id" in urls["/old/report"].params and "next" in urls["/crawl/page"].params
    assert "other.example" in res.out_of_scope
    calls = [json.loads(line) for line in argv_log.read_text(encoding="utf-8").splitlines()]
    katana = next(c for c in calls if c[0] == "katana")
    assert katana[katana.index("-fs") : katana.index("-fs") + 2] == ["-fs", "fqdn"]
    assert "-dr" in katana and any("bp-test" in a for a in katana) and "X-Bug-Bounty: tester" in katana
    gau = next(c for c in calls if c[0] == "gau")
    assert "--subs" not in gau and gau[-1] == "127.0.0.1"


def test_missing_tools_are_reported(ws, site, monkeypatch):
    monkeypatch.setattr(recon.shutil, "which", lambda name: None)
    res, _, _, _ = _run(ws, site, use_tools=True)
    assert res.tools == {"gau": "not installed", "katana": "not installed"}


# -- the index -----------------------------------------------------------------------------------


def test_every_card_is_reachable_from_the_index():
    idx = recon_map.parse(INDEX)
    cards = {p.stem for p in INDEX.parent.glob("*.md") if p.name != "_index.md"}
    assert idx.cards == cards
    reachable = {c for _, c in idx.params + idx.paths + idx.markers}
    assert cards - reachable <= {"apk"}, cards - reachable  # an app in scope: no web signal to match


@pytest.mark.parametrize(
    ("kind", "value", "card"),
    [
        ("param", "user_id", "idor"),
        ("param", "X-Tenant-Id", "idor"),
        ("param", "redirect_uri", "oauth"),
        ("param", "returnTo", "open-redirect"),
        ("param", "template", "ssti"),
        ("param", "__proto__", "api-misconfig"),
        ("path", "/api/admin/users", "auth-bypass"),
        ("path", "/.git/config", "source-leak"),
        ("path", "/odata/$metadata", "api-misconfig"),
        ("path", "/rest/basket/6", "idor"),
        ("path", "/v1/legacy/x", "shadow-api"),
        ("path", "/upload", "file-upload"),
        ("path", "/oauth/authorize", "oauth"),
    ],
)
def test_index_signals(kind, value, card):
    idx = recon_map.parse(INDEX)
    hits = recon_map.cards_for_param(idx, value) if kind == "param" else recon_map.cards_for_url(idx, value)
    assert card in hits, hits


def test_index_does_not_overmatch():
    idx = recon_map.parse(INDEX)
    assert recon_map.cards_for_url(idx, "/administrator-guide") == []
    assert recon_map.cards_for_url(idx, "/assets/logo") == []
    assert "cors" not in recon_map.cards_for_response(idx, [], "the origin of the species", [], [])


# -- a tiny JSON Schema check (stdlib only: type, required, properties, items, enum, const) ---------


def _validate(value, schema, where):  # noqa: ANN001, ANN202
    types = schema.get("type")
    if types:
        allowed = types if isinstance(types, list) else [types]
        py = {
            "object": dict, "array": list, "string": str, "integer": int, "number": (int, float),
            "boolean": bool, "null": type(None),
        }  # fmt: skip
        if not any(isinstance(value, py[t]) and not (t == "integer" and isinstance(value, bool)) for t in allowed):
            yield f"{where}: {type(value).__name__} is not {types}"
            return
    if "const" in schema and value != schema["const"]:
        yield f"{where}: {value!r} != {schema['const']!r}"
    if "enum" in schema and value not in schema["enum"]:
        yield f"{where}: {value!r} not in {schema['enum']}"
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                yield f"{where}: missing {key}"
        props = schema.get("properties", {})
        for key, sub in value.items():
            if key in props:
                yield from _validate(sub, props[key], f"{where}.{key}")
            elif schema.get("additionalProperties") is False:
                yield f"{where}: unexpected {key}"
            elif isinstance(schema.get("additionalProperties"), dict):
                yield from _validate(sub, schema["additionalProperties"], f"{where}.{key}")
    if isinstance(value, list) and "items" in schema:
        for n, sub in enumerate(value):
            yield from _validate(sub, schema["items"], f"{where}[{n}]")


def test_attack_surface_written_by_hand_first_stays_below(ws, site):
    path = ws / "notes" / "attack-surface.md"
    path.write_text("# Attack Surface Map\n\n## Checkout\nThe coupon flow looks racy.\n", encoding="utf-8")
    _run(ws, site)
    text = path.read_text(encoding="utf-8")
    assert text.startswith("# Attack Surface Map\n\n" + recon.START)
    assert text.index(recon.END) < text.index("The coupon flow looks racy.")


def test_template_literal_routes_keep_their_method(ws, site):
    _, items, _, _ = _run(ws, site)
    found = {(i.method, i.url.replace(site.base, "")): i for i in items}
    checkout = found[("POST", "/rest/basket/{id}/checkout")]
    assert checkout.params == {"couponData": "body", "orderDetails": "body"} and "idor" in checkout.cards


def test_rest_collection_and_auth_answer(ws, site):
    _, items, _, _ = _run(ws, site, probe=60)
    cards = next(i for i in items if i.url.endswith("/api/Cards"))
    assert cards.status == 401 and cards.cards[:1] == ["idor"] and "auth-bypass" in cards.cards


def test_spa_shell_is_not_taken_for_an_endpoint(ws):
    with Site(spa=True) as spa:
        _, items, _, mf = _run(ws, spa, probe=60)
    found = {i.url.replace(spa.base, ""): i for i in items}
    assert "/swagger.json" not in found and "/openapi.json" not in found  # the shell, not an API description
    shells = [i for i in items if i.shell]
    assert shells and all(i.priority == "LOW" for i in shells)
    assert "(app shell)" in (ws / "notes" / "attack-surface.md").read_text(encoding="utf-8")


# -- holes Claude-BugHunter found in its recon, checked on ours ----------------------------------


def _bare_recon(ws: Path) -> recon.Recon:
    return recon.Recon(_client(ws), recon_map.parse(INDEX), log=lambda m: None)


def test_openapi_path_keys_never_change_the_host(ws, site):
    # their #259: a path key like "@evil.example/x" or ".evil.example/x" glued to the base became another host
    rec = _bare_recon(ws)
    spec = {"paths": {"@evil.example.org/x": {"get": {}}, ".evil.example.org/y": {"get": {}}, "/ok": {"get": {}}}}
    rec._openapi(json.dumps(spec), site.base, site.base + "/openapi.json")
    urls = sorted(url for _, url in rec.items)
    assert urls == [site.base + "/.evil.example.org/y", site.base + "/@evil.example.org/x", site.base + "/ok"]
    assert not rec.result.out_of_scope


def test_openid_configuration_endpoints_go_through_the_scope(ws, site):
    # endpoints of a discovery document on another host are listed as seen, never added or requested
    rec = _bare_recon(ws)
    idp = "https://idp.partner.example"
    doc = {
        "issuer": site.base,
        "authorization_endpoint": site.base + "/authorize",
        "token_endpoint": idp + "/token",
        "jwks_uri": idp + "/jwks",
    }
    headers = [("Content-Type", "application/json")]
    answer = Response(site.base + "/.well-known/openid-configuration", "GET", 200, headers, json.dumps(doc).encode())
    rec.client.get = lambda url, **kw: answer
    rec._probe_known(site.base, "/.well-known/openid-configuration")
    urls = {url for _, url in rec.items}
    assert site.base + "/authorize" in urls and not any("partner" in u for u in urls)
    assert "idp.partner.example" in rec.result.out_of_scope


@needs_node
def test_first_request_keeps_brackets_literal_and_the_guard_reads_it(make_ws):
    # their 0c4387d: without -g, ?filter[name]=1 is a curl glob (rc 3, or a fan-out the guard never saw)
    ws = make_ws(inScope=["app.example.com"], uaTag="bp-test", requireConfirm=False)
    item = recon.Item("GET", "https://app.example.com/api/items")
    item.params["filter[name]"] = "query"
    cmd = recon.first_request(item, "Mozilla/5.0 bp-test", {})
    argv = shlex.split(cmd)
    assert "-g" in argv and argv[-2:] == ["--", "https://app.example.com/api/items?filter[name]=1"]
    assert scope.check(ws, cmd).decision == "allow"
    other = recon.first_request(recon.Item("GET", "https://evil.example.org/x"), "Mozilla/5.0 bp-test", {})
    assert scope.check(ws, other).decision == "deny"


def test_first_request_quotes_shell_metacharacters_from_the_site():
    # their GHSA-pmmw: a URL from the site with $(...) ran on the hunter's machine when pasted
    item = recon.Item("GET", "https://app.example.com/a$(touch pwned)`id`;b|c")
    item.params["q'x"] = "query"
    cmd = recon.first_request(item, "UA tag", {"X-Bug-Bounty": "me; rm -rf ~"})
    assert shlex.split(cmd)[-1] == "https://app.example.com/a$(touch pwned)`id`;b|c?q'x=1"
    assert "'X-Bug-Bounty: me; rm -rf ~'" in cmd
    assert "$(touch" not in cmd.replace("'https://app.example.com/a$(touch pwned)`id`;b|c?q'", "")
