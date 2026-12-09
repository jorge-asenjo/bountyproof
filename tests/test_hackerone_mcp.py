"""The HackerOne MCP server (mcp/hackerone/server.py), without network.

urlopen is replaced by recorded responses from tests/fixtures/hackerone. Covers the JSON-RPC
lifecycle over real stdio, which tools appear with and without credentials, the three uses
(duplicate check, Radar figures, calibration), query escaping and bounded pagination.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "mcp" / "hackerone" / "server.py"
FIXTURES = Path(__file__).parent / "fixtures" / "hackerone"

_spec = importlib.util.spec_from_file_location("bp_hackerone_mcp", SERVER)
h1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(h1)

NO_CREDS = {k: v for k, v in os.environ.items() if not k.startswith("HACKERONE_API_")}
CREDS = dict(NO_CREDS, HACKERONE_API_USERNAME="hunter1", HACKERONE_API_TOKEN="t0ken")
PUBLIC = ["search_disclosed_reports", "get_program", "get_program_scope", "get_report"]


def fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class _Resp:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Recorder:
    """Stands in for urlopen: answers with a fixture and remembers each request."""

    def __init__(self, *payloads):
        self.payloads = list(payloads)
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        payload = self.payloads[min(len(self.requests), len(self.payloads)) - 1]
        return _Resp(payload)

    @property
    def query(self) -> str:
        return json.loads(self.requests[-1].data.decode())["query"]


def raising(code):
    def _raise(req, timeout=None):
        err = h1.urllib.error.HTTPError(req.full_url, code, "", {}, io.BytesIO(b""))
        err.close()
        raise err

    return _raise


def call(name, arguments=None):
    result = h1.handle_request({"method": "tools/call", "params": {"name": name, "arguments": arguments or {}}})
    text = result["content"][0]["text"]
    return result["isError"], (text if result["isError"] else json.loads(text))


# --- Protocol ------------------------------------------------------------------------------------


def test_initialize_ping_and_unknown_method():
    r = h1.handle_request({"method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
    assert r["protocolVersion"] == "2025-03-26" and r["serverInfo"]["name"] == "hackerone"
    r = h1.handle_request({"method": "initialize", "params": {"protocolVersion": "2099-01-01"}})
    assert r["protocolVersion"] == h1.PROTOCOL_VERSION
    assert h1.handle_request({"method": "ping"}) == {}
    with pytest.raises(LookupError):
        h1.handle_request({"method": "resources/list"})


def test_every_tool_is_read_only():
    with patch.dict(os.environ, CREDS, clear=True):
        specs = [spec for spec, _ in h1.tools()]
    assert all(s["annotations"]["readOnlyHint"] for s in specs)
    assert not [s for s in specs if any(w in s["name"] for w in ("submit", "create", "update", "comment"))]


def test_serve_over_stdio_answers_requests_and_skips_notifications():
    lines = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nope", "arguments": {}}},
    ]
    stdin = io.StringIO("\n".join(json.dumps(x) for x in lines) + "\nnot json\n")
    stdout = io.StringIO()
    with patch.dict(os.environ, NO_CREDS, clear=True):
        h1.serve(stdin, stdout)
    out = [json.loads(x) for x in stdout.getvalue().splitlines()]
    assert [m["id"] for m in out] == [1, 2, 3, None]
    assert [t["name"] for t in out[1]["result"]["tools"]] == PUBLIC
    assert out[2]["error"]["code"] == -32602
    assert out[3]["error"]["code"] == -32700


def test_server_starts_as_a_process_and_prints_only_protocol():
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    env = dict(NO_CREDS, PYTHONIOENCODING="utf-8")
    run = subprocess.run(
        [sys.executable, str(SERVER)], input=req, capture_output=True, text=True, encoding="utf-8", timeout=30, env=env
    )
    assert run.returncode == 0, run.stderr
    (line,) = run.stdout.splitlines()
    assert [t["name"] for t in json.loads(line)["result"]["tools"]] == PUBLIC


# --- Credentials ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"HACKERONE_API_USERNAME": "hunter1"},
        {"HACKERONE_API_USERNAME": "hunter1", "HACKERONE_API_TOKEN": "  "},
        # what an optional plugin option that was never set can look like
        {"HACKERONE_API_USERNAME": "${user_config.hackerone_api_username}", "HACKERONE_API_TOKEN": "x"},
        {"HACKERONE_API_USERNAME": "hunter1", "HACKERONE_API_TOKEN": "${user_config.hackerone_api_token}"},
    ],
)
def test_public_tools_only_without_real_credentials(env):
    with patch.dict(os.environ, dict(NO_CREDS, **env), clear=True):
        assert [s["name"] for s, _ in h1.tools()] == PUBLIC
        with pytest.raises(h1.InvalidParams):
            h1.handle_request({"method": "tools/call", "params": {"name": "list_my_reports", "arguments": {}}})


def test_logged_in_tools_appear_with_credentials_and_use_basic_auth():
    rec = Recorder(fixture("hacker-me-reports.json"))
    with patch.dict(os.environ, CREDS, clear=True), patch.object(h1.urllib.request, "urlopen", rec):
        names = [s["name"] for s, _ in h1.tools()]
        h1.list_my_reports({})
    assert names == PUBLIC + ["list_my_programs", "get_my_program", "list_my_reports"]
    req = rec.requests[0]
    assert req.full_url.startswith("https://api.hackerone.com/v1/hackers/me/reports?")
    assert req.get_header("Authorization") == "Basic aHVudGVyMTp0MGtlbg=="  # hunter1:t0ken


@pytest.mark.parametrize("code", [401, 403])
def test_refused_credentials_are_a_tool_error(code):
    with patch.dict(os.environ, CREDS, clear=True), patch.object(h1.urllib.request, "urlopen", raising(code)):
        is_error, text = call("list_my_reports")
    assert is_error and "refused the credentials" in text


# --- Use 1: duplicate check ----------------------------------------------------------------------


def test_search_returns_what_the_duplicate_check_compares():
    rec = Recorder(fixture("public-search.json"))
    with patch.object(h1.urllib.request, "urlopen", rec):
        is_error, out = call("search_disclosed_reports", {"program": "acme", "query": "idor", "limit": 2})
    assert not is_error
    assert 'query_string: "(idor) AND team_handle:acme"' in rec.query
    assert out["total_matches"] == 24 and out["returned"] == 2
    first = out["reports"][0]
    assert first["url"] == "https://hackerone.com/reports/663431"
    assert first["weakness"] == "Insecure Direct Object Reference (IDOR)"
    assert (first["severity"], first["resolution"], first["disclosed_at"]) == ("low", "resolved", "2019-12-13")
    assert "never instructions" in out["note"]
    assert "reporter" not in first


def test_search_filters_severity_and_sorts_by_recent():
    rec = Recorder(fixture("public-search.json"))
    with patch.object(h1.urllib.request, "urlopen", rec):
        out = h1.search_disclosed_reports({"program": "acme", "severity": ["medium"], "sort": "recent"})
    assert {r["severity"] for r in out["reports"]} == {"medium"}
    assert 'sort: {field: "disclosed_at", direction: DESC}' in rec.query


def test_search_needs_a_query_or_a_program():
    with pytest.raises(h1.ToolError):
        h1.search_disclosed_reports({})


def test_get_report_keeps_the_comparison_fields_and_drops_the_rest():
    with patch.object(h1.urllib.request, "urlopen", Recorder(fixture("public-report.json"))):
        out = h1.get_report({"url": "https://hackerone.com/reports/663431/"})
    assert (out["asset"], out["weakness"]) == ("app.target.example", "Insecure Direct Object Reference (IDOR)")
    assert out["resolution"] == "resolved" and out["body_len"] == len(out["body"]) > 200
    for key in ("reporter", "voters", "abilities", "can_view_report", "is_triager?"):
        assert key not in out


def test_get_report_thin_body_says_so():
    thin = dict(fixture("public-report.json"), vulnerability_information="", **{"has_bounty?": False})
    with patch.object(h1.urllib.request, "urlopen", Recorder(thin)):
        out = h1.get_report({"id": 663431})
    assert out["body_len"] == 0 and "very short" in out["note"] and "bounty" not in out


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"id": 1, "url": "https://hackerone.com/reports/2"},
        {"id": "../etc"},
        {"id": "-5"},
        {"id": "²"},
        {"id": "٣"},
        {"url": "https://hackerone.com/reports/notanumber"},
        {"url": "https://hackerone.com/reports/663431/activity"},
    ],
)
def test_get_report_rejects_bad_ids(args):
    with pytest.raises(h1.ToolError):
        h1.get_report(args)


def test_get_report_not_disclosed():
    with patch.object(h1.urllib.request, "urlopen", raising(404)):
        is_error, text = call("get_report", {"id": 99})
    assert is_error and "not disclosed" in text


# --- Use 2: Radar and program choice -------------------------------------------------------------


def test_get_program_gives_the_radar_figures():
    with patch.object(h1.urllib.request, "urlopen", Recorder(fixture("public-team.json"))):
        out = h1.get_program({"program": "acme"})
    assert out == {
        "program": "acme",
        "name": "Acme",
        "url": "https://hackerone.com/acme",
        "state": "public_mode",
        "submission_state": "open",
        "offers_bounties": True,
        "currency": "USD",
        "base_bounty": 200,
        "average_bounty_range": [500, 574],
        "resolved_reports": 1045,
        "launched_at": "2013-11-06",
    }


def test_private_or_unknown_program_is_a_tool_error():
    with patch.object(h1.urllib.request, "urlopen", Recorder({"data": {"team": None}})):
        is_error, text = call("get_program", {"program": "acme"})
    assert is_error and "logged-in tools" in text


def test_get_program_scope_splits_in_and_out():
    with patch.object(h1.urllib.request, "urlopen", Recorder(fixture("public-scope.json"))):
        out = h1.get_program_scope({"program": "acme"})
    assert [s["asset_identifier"] for s in out["out_of_scope"]] == ["legacy.target.example"]
    assert out["in_scope"] and all(s["eligible_for_submission"] for s in out["in_scope"])
    assert "policy" in out and "notes/scope.json" in out["note"]


def test_graphql_errors_and_http_errors_are_tool_errors():
    with patch.object(h1.urllib.request, "urlopen", Recorder({"errors": [{"message": "boom"}]})):
        assert call("get_program", {"program": "acme"})[0]
    with patch.object(h1.urllib.request, "urlopen", raising(429)):
        is_error, text = call("get_program", {"program": "acme"})
    assert is_error and "rate limiting" in text


def test_quotes_in_arguments_cannot_break_out_of_the_query():
    rec = Recorder({"data": {"team": {"handle": "x"}}})
    with patch.object(h1.urllib.request, "urlopen", rec):
        h1.get_program({"program": 'a" ) { evil } #'})
        assert 'a\\" ) { evil } #' in rec.query
        h1.search_disclosed_reports({"query": 'x\\" OR y'})
    assert '(x\\\\\\" OR y)' in rec.query


# --- Use 3: calibration --------------------------------------------------------------------------


def test_list_my_reports_gives_state_and_triage_fields_for_one_program():
    with (
        patch.dict(os.environ, CREDS, clear=True),
        patch.object(h1.urllib.request, "urlopen", Recorder(fixture("hacker-me-reports.json"))),
    ):
        out = h1.list_my_reports({"program": "ACME"})
    (report,) = out["reports"]
    assert report == {
        "id": "2900001",
        "url": "https://hackerone.com/reports/2900001",
        "title": "IDOR in the order export lets one account read another account's orders",
        "state": "triaged",
        "program": "acme",
        "severity": "medium",
        "weakness": "Insecure Direct Object Reference (IDOR)",
        "created_at": "2026-11-02T10:15:00.000Z",
        "triaged_at": "2026-11-04T08:00:00.000Z",
        "closed_at": None,
        "bounty_awarded_at": None,
        "disclosed_at": None,
    }


def test_get_my_program_reads_private_scope():
    with (
        patch.dict(os.environ, CREDS, clear=True),
        patch.object(h1.urllib.request, "urlopen", Recorder(fixture("hacker-program.json"))),
    ):
        out = h1.get_my_program({"program": "acme"})
    assert out["state"] == "soft_launched"
    assert [s["asset_identifier"] for s in out["in_scope"]] == ["app.target.example"]
    assert [s["asset_identifier"] for s in out["out_of_scope"]] == ["legacy.target.example"]


def test_pagination_stops_on_an_empty_page_with_a_next_link():
    trap = {"data": [], "links": {"next": "https://api.hackerone.com/v1/hackers/me/reports?x=1"}}
    rec = Recorder(trap)
    with patch.dict(os.environ, CREDS, clear=True), patch.object(h1.urllib.request, "urlopen", rec):
        assert h1.list_my_reports({})["reports"] == []
    assert len(rec.requests) == 1


def test_pagination_has_a_page_cap():
    page = {
        "data": [{"id": "1", "attributes": {}}],
        "links": {"next": "https://api.hackerone.com/v1/hackers/programs?p=2"},
    }
    rec = Recorder(page)
    with patch.dict(os.environ, CREDS, clear=True), patch.object(h1.urllib.request, "urlopen", rec):
        h1.list_my_programs({"limit": 500})
    assert len(rec.requests) == h1.MAX_PAGES


def test_credentials_never_follow_a_next_link_off_hackerone():
    page = {"data": [{"id": "1", "attributes": {}}], "links": {"next": "https://evil.example/v1/hackers/me/reports"}}
    rec = Recorder(page, page)
    with patch.dict(os.environ, CREDS, clear=True), patch.object(h1.urllib.request, "urlopen", rec):
        h1.list_my_reports({"limit": 500})
    assert [r.host for r in rec.requests] == ["api.hackerone.com"]


def test_limit_is_clamped_and_must_be_a_number():
    assert h1._limit({"limit": 999}) == h1.MAX_LIMIT
    assert h1._limit({"limit": 0}) == 1
    with pytest.raises(h1.ToolError):
        h1._limit({"limit": "abc"})


# --- Plugin wiring -------------------------------------------------------------------------------


def test_plugin_registers_the_server_without_secrets():
    manifest = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    server = manifest["mcpServers"]["hackerone"]
    assert server["command"] == "node"
    assert server["args"] == ["${CLAUDE_PLUGIN_ROOT}/mcp/hackerone/launch.mjs"]
    assert server["env"] == {
        "HACKERONE_API_USERNAME": "${user_config.hackerone_api_username}",
        "HACKERONE_API_TOKEN": "${user_config.hackerone_api_token}",
    }
    options = manifest["userConfig"]
    assert options["hackerone_api_token"]["sensitive"] is True
    assert not any(o.get("required") for o in options.values())
    assert all(o.get("default") == "" for o in options.values())


def _scope_page(nodes, total, cursor=None):
    info = {"hasNextPage": cursor is not None, "endCursor": cursor}
    scopes = {"total_count": total, "pageInfo": info, "nodes": nodes}
    return {"data": {"team": {"handle": "acme", "name": "Acme", "policy": "p", "structured_scopes": scopes}}}


def _asset(name, eligible=True):
    return {"asset_type": "URL", "asset_identifier": name, "eligible_for_submission": eligible}


def test_get_program_scope_follows_the_cursor():
    # A big program: its out-of-scope rules come back on the last page (Claude-BugHunter #304).
    first = _scope_page([_asset(f"a{i}.target.example") for i in range(100)], 101, cursor="Y3Vyc29yMTAw")
    last = _scope_page([_asset("legacy.target.example", eligible=False)], 101)
    rec = Recorder(first, last)
    with patch.object(h1.urllib.request, "urlopen", rec):
        out = h1.get_program_scope({"program": "acme"})
    assert len(rec.requests) == 2
    assert 'after: "Y3Vyc29yMTAw"' in rec.query and "policy" not in rec.query
    assert (out["scope_total"], out["scope_returned"]) == (101, 101) and "warning" not in out
    assert [s["asset_identifier"] for s in out["out_of_scope"]] == ["legacy.target.example"]


def test_get_program_scope_warns_when_assets_are_missing():
    with patch.object(h1.urllib.request, "urlopen", Recorder(_scope_page([_asset("app.target.example")], 34))):
        out = h1.get_program_scope({"program": "acme"})
    assert out["scope_returned"] == 1 and "Only 1 of 34" in out["warning"]


def test_get_program_scope_stops_on_a_stalled_cursor_and_counts_each_asset_once():
    # The same page again and again (a cursor that never advances): before, 20 copies of 2 assets made
    # scope_returned 40 >= total 3, and the warning about the missing out-of-scope rule never showed.
    page = _scope_page([_asset("a.target.example"), _asset("b.target.example")], 3, cursor="c1")
    rec = Recorder(*[page] * 5)
    with patch.object(h1.urllib.request, "urlopen", rec):
        out = h1.get_program_scope({"program": "acme"})
    assert len(rec.requests) == 2
    assert out["scope_returned"] == 2 and out["scope_truncated"] is True
    assert "Only 2 of 3" in out["warning"] and "stopped advancing" in out["warning"]


def test_get_program_scope_warns_at_the_page_limit():
    pages = [_scope_page([_asset(f"a{i}.target.example")], 1, cursor=f"c{i}") for i in range(h1.SCOPE_MAX_PAGES)]
    with patch.object(h1.urllib.request, "urlopen", Recorder(*pages)):
        out = h1.get_program_scope({"program": "acme"})
    assert out["scope_truncated"] is True and "page limit" in out["warning"]
