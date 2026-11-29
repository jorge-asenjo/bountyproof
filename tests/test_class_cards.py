"""The class cards in reference/classes: one shape for all, an index that routes to each, credited.

The report URLs are checked against the reference library offline (it is not in this repository);
here we only check that a card links nothing but disclosed reports and its credits.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CARDS = ROOT / "reference" / "classes"

SECTIONS = [
    "When to suspect",
    "Tests",
    "The check that separates a real bug from a 200 OK",
    "What triagers reject",
    "Chains that make it pay",
    "Typical severity",
    "Public reports",
    "Credits",
]

CLASSES = {
    # pay and fit the audience
    "idor", "auth-bypass", "ato", "oauth", "business-logic", "race-condition", "ssrf", "graphql",
    "mfa-bypass", "jwt-crypto", "file-upload", "api-misconfig", "cache-poison", "xss", "sqli", "cors",
    "open-redirect", "session", "forgot-password", "saml", "ssti", "rce", "lfi", "source-leak", "llm-ai",
    "http-smuggling", "host-header", "csrf", "deserialization", "nosqli", "subdomain-takeover",
    # stacks and mobile
    "nextjs", "nodejs", "springboot", "laravel", "aspnet", "spa-api", "shadow-api", "fintech-graphql",
    "websocket", "grpc", "k8s", "cicd", "cloud-misconfig", "apk",
}  # fmt: skip

REPORT = re.compile(r"https://hackerone\.com/reports/\d+")
CREDIT_LINKS = {
    "https://github.com/elementalsouls/Claude-BugHunter",
    "https://creativecommons.org/licenses/by/4.0/",
}
NO_REPORTS = "None in the reference library's verified set for this class."


def cards() -> list[Path]:
    return sorted(p for p in CARDS.glob("*.md") if not p.name.startswith("_"))


def section(text: str, name: str) -> str:
    match = re.search(rf"^## {re.escape(name)}\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    assert match, name
    return match.group(1)


def test_every_class_has_a_card_and_nothing_else():
    assert {p.stem for p in cards()} == CLASSES


@pytest.mark.parametrize("card", cards(), ids=lambda p: p.stem)
def test_card_has_the_fixed_shape(card: Path):
    text = card.read_text(encoding="utf-8")
    assert text.startswith("# ")
    assert re.findall(r"^## (.+)$", text, re.M) == SECTIONS
    assert 1000 <= len(text.split()) <= 2000


@pytest.mark.parametrize("card", cards(), ids=lambda p: p.stem)
def test_card_links_only_disclosed_reports_and_credits(card: Path):
    text = card.read_text(encoding="utf-8")
    prose = re.sub(r"`[^`]*`", " ", re.sub(r"```.*?```", " ", text, flags=re.S))  # payloads aren't links
    for url in re.findall(r"https?://[^\s)>,]+", prose):
        url = url.rstrip(".")
        assert REPORT.fullmatch(url) or url in CREDIT_LINKS, url
    reports = section(text, "Public reports")
    assert REPORT.search(reports) or NO_REPORTS in reports
    assert "CC BY 4.0" in section(text, "Credits")


@pytest.mark.parametrize("card", cards(), ids=lambda p: p.stem)
def test_cross_links_point_at_files_that_exist(card: Path):
    text = card.read_text(encoding="utf-8").split("\n## Credits")[0]  # Credits names the source files
    for name in re.findall(r"`([a-z0-9-]+\.md)`", text):
        assert (CARDS / name).is_file(), name
    for name in re.findall(r"`\.\./([a-z0-9-]+\.md)`", text):
        assert (CARDS.parent / name).is_file(), name


def test_index_routes_to_every_card():
    index = (CARDS / "_index.md").read_text(encoding="utf-8")
    linked = set(re.findall(r"\]\(([a-z0-9-]+)\.md\)", index))
    assert linked == CLASSES


def test_credits_name_every_card():
    credits = (ROOT / "docs" / "credits.md").read_text(encoding="utf-8")
    missing = [name for name in sorted(CLASSES) if f"`{name}`" not in credits]
    assert not missing


@pytest.mark.parametrize("agent", ["discoverer", "validator"])
def test_agents_load_cards_on_demand(agent: str):
    text = (ROOT / "agents" / f"{agent}.md").read_text(encoding="utf-8")
    assert "reference/classes/_index.md" in text


def test_a_new_workspace_carries_the_cards(make_ws):
    ws = make_ws()
    assert (ws / "reference" / "classes" / "_index.md").is_file()
    assert (ws / "reference" / "classes" / "idor.md").is_file()
