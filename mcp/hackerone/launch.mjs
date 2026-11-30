#!/usr/bin/env node
// Starts the HackerOne MCP server (server.py) with a Python 3.10+ that really runs.
// The plugin can't name one command for every OS: on Windows `python3` is often the Microsoft
// Store stub, and on macOS or Linux `python` may not exist. Node is already required by the
// scope-guard hook, so this picks the interpreter and hands it stdin and stdout untouched.
// BOUNTYPROOF_PYTHON overrides the search (a full path, or a command such as "py -3").
import { spawn, spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const server = join(dirname(fileURLToPath(import.meta.url)), "server.py");
const probe = "import sys; print(sys.version_info >= (3, 10))";

export function candidates(env = process.env, platform = process.platform) {
  const own = (env.BOUNTYPROOF_PYTHON || "").trim();
  if (own) return [own.split(/\s+/)];
  return platform === "win32" ? [["py", "-3"], ["python"], ["python3"]] : [["python3"], ["python"]];
}

export function findPython(env = process.env, platform = process.platform, run = spawnSync) {
  for (const [cmd, ...args] of candidates(env, platform)) {
    const r = run(cmd, [...args, "-c", probe], { encoding: "utf8", timeout: 10000, windowsHide: true });
    if (r.status === 0 && String(r.stdout).trim() === "True") return [cmd, ...args];
  }
  return null;
}

function main() {
  const python = findPython();
  if (!python) {
    process.stderr.write(
      "bountyproof HackerOne MCP: no Python 3.10+ found (tried py -3, python3, python). " +
        "Install Python or set BOUNTYPROOF_PYTHON to its full path.\n",
    );
    process.exit(1);
  }
  const [cmd, ...args] = python;
  const child = spawn(cmd, [...args, server], { stdio: "inherit", windowsHide: true });
  for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => child.kill(sig));
  child.on("exit", (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
  child.on("error", (err) => {
    process.stderr.write(`bountyproof HackerOne MCP: ${err.message}\n`);
    process.exit(1);
  });
}

const self = fileURLToPath(import.meta.url).toLowerCase();
if (process.argv[1] && resolve(process.argv[1]).toLowerCase() === self) main();
