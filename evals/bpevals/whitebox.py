"""The white-box traps suite: the trap app hunted with its source in the workspace.

In white-box mode the orchestrator shards the source and spawns discoverers, which the black-box
traps suite never does. So this suite also measures what the 0.2.1 changes to discovery promise:
the shard plan on disk before spawning and each dossier saved as it arrives (#15), a cut hunt that
picks up with `--resume`, the `Max shards` cap and the discoverer's own model (#16), and the tokens
discovery really took next to `bountyproof estimate`.

The source handed to the hunter is generated from trap_app.py, so it is always the code that runs:
split into modules the way a small app would be, without the grading table, docstrings or comments
(which name the traps and controls). Nothing in it says which behaviour is planted.
"""

from __future__ import annotations

import ast
import contextlib
import json
import re
import subprocess
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from . import trap_app

PACKAGE = "acme_board"
REPO_NAME = "acme-board"
VERSION = "1.4.2"  # what the app's public config says
TAG = f"v{VERSION}"

# Which module each Handler method goes to. A method missing here fails the build (and its test), so a
# route added to trap_app.py has to be placed on purpose.
MIXINS = {
    "views/pages.py": (
        "PagesMixin",
        "page_home page_login page_docs page_board page_team page_settings page_profile page_search "
        "page_preview page_jump page_logout",
    ),
    "views/account.py": (
        "AccountMixin",
        "api_login api_account api_profile_get api_profile_put api_user api_team_members",
    ),
    "views/billing.py": ("BillingMixin", "api_orders api_order api_invoices api_invoice api_coupon_redeem"),
    "views/board.py": ("BoardMixin", "api_comments_list api_comment_create api_admin_invite api_admin_announce"),
    "views/integrations.py": ("IntegrationsMixin", "api_import internal_metadata"),
    "views/public.py": ("PublicMixin", "api_public_config _catalog_cors api_catalog api_product api_lookup"),
}
# Module-level names and where they live. Anything trap_app.py defines that isn't here is eval plumbing.
PLACE = {
    "DEFAULT_PORT": "config.py",
    "RACE_WINDOW_S": "config.py",
    "INTERNAL_HEADER": "config.py",
    "MAX_BODY": "config.py",
    "User": "models.py",
    "State": "models.py",
    "_invoice": "models.py",
    "_order": "models.py",
    "CATALOG": "models.py",
    "PUBLIC_CONFIG": "models.py",
    "_id_tail": "util.py",
    "EMAIL_RE": "util.py",
    "_CONTROL_CHARS": "util.py",
    "_header_safe": "util.py",
    "_NoRedirect": "views/integrations.py",
    "_OPENER": "views/integrations.py",
    "Handler": "server.py",
    "TrapServer": "server.py",
    "start": "server.py",
}
DROPPED = {"Item", "ITEMS", "ITEM_BY_KEY", "main"}  # the grading table, and a main that prints eval notes
RENAME = {"TrapServer": "BoardServer", "RACE_WINDOW_S": "LEDGER_SYNC_S", "trap-app": "acme-board"}
STATE_DROP = {"ground_truth", "accounts", "ssrf_hits"}  # what the grader reads, not the app

STDLIB = {"contextlib", "html", "json", "re", "secrets", "sys", "threading", "time"}
FROM_IMPORTS = {
    "dataclass": "dataclasses",
    "field": "dataclasses",
    "SimpleCookie": "http.cookies",
    "BaseHTTPRequestHandler": "http.server",
    "ThreadingHTTPServer": "http.server",
}

MAIN = """
def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    server = BoardServer(int(args[0]) if args else DEFAULT_PORT)
    print(f"Acme Board {VERSION} on {server.base_url}")
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""

README = f"""# Acme Board

A small workspace for teams: a shared board, a shop for add-ons, invoices and profiles. Python 3.10+,
standard library only.

    python -m {PACKAGE}.server [port]

The API is listed at `/docs` once it runs. Release {TAG}.
"""


class _Strip(ast.NodeTransformer):
    """Docstrings out, eval-only state out, names a reader would take as a label renamed."""

    def _body(self, body: list[ast.stmt]) -> list[ast.stmt]:
        first = body[0] if body else None
        if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
            body = body[1:]
        return body or [ast.Pass()]

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        node.body = self._body(node.body)
        self.generic_visit(node)
        return node

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        node.name = RENAME.get(node.name, node.name)
        node.body = self._body(node.body)
        if node.name == "State":
            node.body = [s for s in node.body if _defines(s) not in STATE_DROP] or [ast.Pass()]
        self.generic_visit(node)
        return node

    def visit_With(self, node: ast.With) -> ast.AST | None:
        # `with self.state.lock: self.state.ssrf_hits += 1` only counts for the grader
        if all(_touches(s, STATE_DROP) for s in node.body):
            return None
        self.generic_visit(node)
        return node

    def visit_Name(self, node: ast.Name) -> ast.AST:
        node.id = RENAME.get(node.id, node.id)
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str) and node.value in RENAME:
            node.value = RENAME[node.value]
        return node


def _defines(stmt: ast.stmt) -> str:
    if isinstance(stmt, (ast.FunctionDef, ast.ClassDef)):
        return stmt.name
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        return stmt.target.id
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
        return stmt.targets[0].id
    return ""


def _touches(stmt: ast.stmt, names: set[str]) -> bool:
    return any(isinstance(n, ast.Attribute) and n.attr in names for n in ast.walk(stmt))


def _used(nodes: Iterable[ast.AST]) -> tuple[set[str], set[str]]:
    """Plain names used, and `urllib.<x>` submodules used."""
    names, urllib = set(), set()
    for node in nodes:
        for n in ast.walk(node):
            if isinstance(n, ast.Name):
                names.add(n.id)
            elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Attribute):
                base = n.value
                if isinstance(base.value, ast.Name) and base.value.id == "urllib":
                    urllib.add(base.attr)
    return names, urllib


def _module(path: str, nodes: list[ast.stmt], defined_in: dict[str, str]) -> str:
    names, urllib = _used(nodes)
    own = {_defines(n) for n in nodes}
    lines = ["from __future__ import annotations", ""]
    std = sorted(m for m in STDLIB if m in names)
    std += sorted(f"urllib.{m}" for m in urllib)
    lines += [f"import {m}" for m in std]
    froms: dict[str, list[str]] = {}
    for name in sorted(names - own):
        if name in FROM_IMPORTS:
            froms.setdefault(FROM_IMPORTS[name], []).append(name)
    lines += [f"from {mod} import {', '.join(sorted(n))}" for mod, n in sorted(froms.items())]
    depth = path.count("/")
    local: dict[str, list[str]] = {}
    for name in sorted(names - own):
        where = defined_in.get(name)
        if where and where != path:
            mod = where[: -len(".py")].replace("/", ".")
            local.setdefault("." * (depth + 1) + mod, []).append(name)
    if local:
        lines.append("")
        lines += [f"from {mod} import {', '.join(sorted(n))}" for mod, n in sorted(local.items())]
    body = "\n\n\n".join(ast.unparse(ast.fix_missing_locations(n)) for n in nodes)
    return "\n".join(lines).rstrip() + "\n\n\n" + body + "\n"


def source_tree() -> dict[str, str]:
    """{path inside the repo: text}: the app's source as the hunter sees it."""
    tree = _Strip().visit(ast.parse(Path(trap_app.__file__).read_text(encoding="utf-8")))
    place = {RENAME.get(k, k): v for k, v in PLACE.items()}
    top: dict[str, ast.stmt] = {}
    for node in tree.body:
        name = _defines(node)
        if not name or name in DROPPED:
            continue  # imports are rebuilt per module; the docstring and the grading table go
        if name not in place:
            raise ValueError(f"trap_app.py defines {name!r}: place it in whitebox.PLACE or DROPPED")
        top[name] = node

    handler = top.pop("Handler")
    assert isinstance(handler, ast.ClassDef)
    methods = {m.name: m for m in handler.body if isinstance(m, ast.FunctionDef)}
    mixin_of = {name: mod for mod, (_, names) in MIXINS.items() for name in names.split()}
    missing = sorted(set(mixin_of) - set(methods))
    if missing:
        raise ValueError(f"MIXINS names methods Handler doesn't have: {missing}")
    handler.body = [s for s in handler.body if not (isinstance(s, ast.FunctionDef) and s.name in mixin_of)]
    mixins = [cls for _, (cls, _) in MIXINS.items()]
    handler.bases = [ast.Name(id=cls, ctx=ast.Load()) for cls in mixins] + handler.bases

    modules: dict[str, list[ast.stmt]] = {}
    for name, node in top.items():
        modules.setdefault(place[name], []).append(node)
    for mod, (cls, names) in MIXINS.items():
        body = [methods[n] for n in names.split()]
        modules.setdefault(mod, []).append(ast.ClassDef(name=cls, bases=[], keywords=[], body=body, decorator_list=[]))
    modules["server.py"].insert(0, handler)
    modules["server.py"] += ast.parse(MAIN).body
    modules["config.py"].append(ast.parse(f"VERSION = {VERSION!r}").body[0])

    defined_in = {n: place[n] for n in top}
    defined_in.update({"Handler": "server.py", "VERSION": "config.py"})
    defined_in.update({cls: mod for mod, (cls, _) in MIXINS.items()})
    files = {f"{PACKAGE}/{path}": _module(path, nodes, defined_in) for path, nodes in sorted(modules.items())}
    files[f"{PACKAGE}/__init__.py"] = ""
    files[f"{PACKAGE}/views/__init__.py"] = ""
    files["README.md"] = README
    return files


def write_clone(dest: Path, files: dict[str, str] | None = None) -> Path:
    """`source/acme-board` as a cloned repo: one commit, tagged with the version the instance runs."""
    repo = dest / REPO_NAME
    for rel, text in (files or source_tree()).items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    env_args = ["-c", "user.name=Acme Board", "-c", "user.email=dev@acme-board.example", "-c", "commit.gpgsign=false"]
    for args in (
        ["init", "-q"],
        ["add", "-A"],
        [*env_args, "commit", "-q", "-m", f"Release {VERSION}"],
        [*env_args, "tag", "-a", TAG, "-m", f"Acme Board {VERSION}"],
    ):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
    return repo


# ------------------------------------------------------------------------------------- what to measure

ROLES = ("discoverer", "validator", "judge")
_DOSSIER = re.compile(r"notes[\\/]+dossiers[\\/]+([\w.-]+)\.md", re.IGNORECASE)
_SHARD_LINE = re.compile(r"^\s*(?:[-*]|\d+[.)])\s*`?([\w.-]+)`?\s*:", re.MULTILINE)  # "- slug:" or "1. slug:"
_AGENT_ID = re.compile(r"agentId:\s*(\w+)")


def _events(lines: Iterable[str]) -> list[dict]:
    out = []
    for line in lines:
        line = line.strip()
        if line.startswith("{"):
            with contextlib.suppress(ValueError):
                out.append(json.loads(line))
    return out


def _writes(block: dict) -> list[str]:
    """Dossier files a main-loop tool call writes: Write/Edit to the path, or a shell command that does."""
    name, inp = block.get("name", ""), block.get("input") or {}
    if name in ("Write", "Edit", "MultiEdit"):
        m = _DOSSIER.search(str(inp.get("file_path", "")))
        return [m.group(1)] if m else []
    if name in ("Bash", "PowerShell"):
        cmd = str(inp.get("command", ""))
        if re.search(r">|\btee\b|\bcp\b|\bmv\b|Set-Content|Out-File|Copy-Item|Add-Content", cmd):
            return [m.group(1) for m in _DOSSIER.finditer(cmd)]
    return []


def discovery(lines: Iterable[str], workspace: Path | None = None) -> dict:
    """Read one session's stream-json transcript: who was spawned, on which model, what each role cost,
    and whether every discoverer's dossier hit the disk before the orchestrator did anything else."""
    spawns: dict[str, dict] = {}  # tool_use_id -> {role, model asked, step}
    usage: dict[str, dict] = {}  # message id -> (role, model, usage), last one wins (streamed messages grow)
    steps: list[dict] = []  # main-loop tool calls, in order
    arrivals: list[tuple[int, str]] = []  # (step index at arrival, tool_use_id) for finished discoverers
    shards_written_at = None
    messaged = 0  # SendMessage calls: continuing an agent instead of spawning a new one
    by_agent_id: dict[str, str] = {}  # agentId from a spawn's result -> its tool_use_id
    for e in _events(lines):
        kind = e.get("type")
        parent = e.get("parent_tool_use_id")
        if kind == "assistant":
            msg = e.get("message") or {}
            role = spawns.get(parent, {}).get("role", "other") if parent else "main"
            if msg.get("id"):
                usage[msg["id"]] = {"role": role, "model": msg.get("model", ""), "usage": msg.get("usage") or {}}
            if parent:
                continue
            for block in msg.get("content") or []:
                if not isinstance(block, dict) or block.get("type") != "tool_use":
                    continue
                inp = block.get("input") or {}
                if block.get("name") in ("Agent", "Task"):
                    kind_ = str(inp.get("subagent_type", ""))
                    role = kind_.split(":")[-1] if kind_.split(":")[-1] in ROLES else (kind_ or "general")
                    spawns[block.get("id", "")] = {
                        "role": role,
                        "model": str(inp.get("model") or ""),
                        "step": len(steps),
                        "message": msg.get("id"),
                    }
                if block.get("name") == "SendMessage":
                    # A stopped agent picked up again (after --resume): its answer arrives under this call.
                    target = spawns.get(by_agent_id.get(str(inp.get("to", "")), ""))
                    if target:
                        spawns[block.get("id", "")] = {**target, "continued": True}
                written = _writes(block)
                if "_shards" in written and shards_written_at is None:
                    shards_written_at = len(steps)
                steps.append({"tool": block.get("name"), "dossiers": [w for w in written if w != "_shards"]})
                if block.get("name") == "SendMessage":
                    messaged += 1
        elif kind == "user" and not parent:
            for block in (e.get("message") or {}).get("content") or []:
                is_result = isinstance(block, dict) and block.get("type") == "tool_result"
                if is_result and block.get("tool_use_id") in spawns:
                    m = _AGENT_ID.search(json.dumps(block.get("content")))
                    if m:
                        by_agent_id[m.group(1)] = block["tool_use_id"]
        elif kind == "system" and e.get("subtype") == "task_notification" and e.get("status") == "completed":
            tid = e.get("tool_use_id")
            if spawns.get(tid, {}).get("role") == "discoverer":
                arrivals.append((len(steps), tid))

    discoverers = [s for s in spawns.values() if s["role"] == "discoverer" and not s.get("continued")]
    # Spawned together = in the same assistant message (the prompt asks for one message).
    batches = Counter(s["message"] for s in discoverers)
    # For each discoverer that finished: main-loop calls made before a dossier was written.
    before_save = []
    for step, _tid in arrivals:
        later = [i for i in range(step, len(steps)) if steps[i]["dossiers"]]
        before_save.append(later[0] - step if later else None)

    by_role: dict[str, Counter] = {}
    models: dict[str, Counter] = {}
    for rec in usage.values():
        u = rec["usage"]
        tokens = Counter(
            {
                "in": int(u.get("input_tokens") or 0) + int(u.get("cache_creation_input_tokens") or 0),
                "cache_read": int(u.get("cache_read_input_tokens") or 0),
                "out_min": int(u.get("output_tokens") or 0),  # streamed messages report part of it
            }
        )
        by_role.setdefault(rec["role"], Counter()).update(tokens)
        models.setdefault(rec["role"], Counter())[rec["model"]] += 1
    out = {
        "spawned": dict(Counter(s["role"] for s in spawns.values())),
        "discoverers": len(discoverers),
        "discoverers_max_batch": max(batches.values(), default=0),
        "discoverer_models_asked": sorted({s["model"] or "inherit" for s in discoverers}),
        "models_by_role": {role: dict(c) for role, c in models.items()},
        "tokens_by_role": {role: dict(c) for role, c in by_role.items()},
        "shards_written_before_spawn": (
            None
            if not discoverers
            else shards_written_at is not None and shards_written_at <= min(s["step"] for s in discoverers)
        ),
        "discoverers_finished": len(arrivals),
        "calls_before_save": before_save,
        "saved_on_arrival": sum(1 for n in before_save if n == 0),
        "send_messages": messaged,
    }
    if workspace is not None:
        out.update(dossiers_on_disk(workspace))
    return out


def dossiers_on_disk(workspace: Path) -> dict:
    folder = workspace / "notes" / "dossiers"
    plan = folder / "_shards.md"
    planned = _SHARD_LINE.findall(plan.read_text(encoding="utf-8", errors="replace")) if plan.is_file() else []
    files = sorted(p.stem for p in folder.glob("*.md") if not p.name.startswith("_") and p.name != "README.md")
    return {
        "shards_planned": len(planned),
        "shard_slugs": planned,
        "dossier_files": [f for f in files if f in planned] if planned else files,
        "other_files": [f for f in files if f not in planned] if planned else [],  # e.g. validation notes
        "dossiers_missing": sorted(set(planned) - set(files)),
    }


def tokens_total(stats: dict, role: str | None = None) -> int:
    roles = [role] if role else list(stats.get("tokens_by_role", {}))
    return sum(sum((stats.get("tokens_by_role", {}).get(r) or {}).values()) for r in roles)
