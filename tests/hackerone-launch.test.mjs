// The launcher that starts the HackerOne MCP server with a Python that really runs.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { candidates, findPython } from "../mcp/hackerone/launch.mjs";

const launcher = join(dirname(fileURLToPath(import.meta.url)), "..", "mcp", "hackerone", "launch.mjs");

test("Windows tries the py launcher first, never only the Store stub", () => {
  assert.deepEqual(candidates({}, "win32"), [["py", "-3"], ["python"], ["python3"]]);
  assert.deepEqual(candidates({}, "darwin"), [["python3"], ["python"]]);
  assert.deepEqual(candidates({ BOUNTYPROOF_PYTHON: "py -3.12" }, "win32"), [["py", "-3.12"]]);
});

test("skips interpreters that fail or are too old", () => {
  const seen = [];
  const run = (cmd) => {
    seen.push(cmd);
    if (cmd === "py") return { status: 9009, stdout: "" }; // Store stub or missing launcher
    if (cmd === "python") return { status: 0, stdout: "False\n" }; // Python 3.8
    return { status: 0, stdout: "True\n" };
  };
  assert.deepEqual(findPython({}, "win32", run), ["python3"]);
  assert.deepEqual(seen, ["py", "python", "python3"]);
  assert.equal(findPython({}, "linux", () => ({ status: 1, stdout: "" })), null);
});

test("starts the server and passes the protocol through", () => {
  const req = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) + "\n";
  const env = { ...process.env, HACKERONE_API_USERNAME: "", HACKERONE_API_TOKEN: "" };
  const r = spawnSync(process.execPath, [launcher], { input: req, encoding: "utf8", env, timeout: 30000 });
  assert.equal(r.status, 0, r.stderr);
  const names = JSON.parse(r.stdout.trim()).result.tools.map((t) => t.name);
  assert.deepEqual(names, ["search_disclosed_reports", "get_program", "get_program_scope", "get_report"]);
});
