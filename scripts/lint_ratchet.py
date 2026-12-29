#!/usr/bin/env python3
"""Fails when code gets worse than what lint-ratchet.json records: a new lint problem, a function already over the limit that grew,
a newly copied block, or an export nothing imports.

  lint_ratchet.py            check (pre-push and CI)
  lint_ratchet.py --update   record improvements; never records a new or worse problem once a baseline exists
  lint_ratchet.py --hook     Claude Code PostToolUse hook: checks only the edited file, exit 2 shows the agent what got worse

Run from the repo root. lint-ratchet.json holds the linter `command` (ruff or oxlint with JSON output), the `paths` and `extensions` it
covers, and `known`: file -> problem -> its sizes (complexity, lines) or, for problems without a size, one 0 each. Two more commands are
optional: `copies` (jscpd) and `exports` (knip). They have to read the whole repo, so --hook leaves them out.
The original is private-tools/scripts/lint_ratchet.py, where its tests are; repos carry copies, so change it there and copy it.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CONFIG = Path("lint-ratchet.json")
SIZE = re.compile(r"too complex \((\d+)|complexity of (\d+)|too many lines \((\d+)")
SPLIT = "Move the part you are changing into its own function with a clear job, and leave the rest."
UNUSED = "Remove it, or start its name with _ if a shared signature needs it."
ADVICE = {
    "C901": SPLIT, "complexity": SPLIT, "max-lines-per-function": SPLIT,
    "BLE001": "Catch the specific exception you expect, or let it fail.",
    "S110": "Handle or log the error. If ignoring it is right, catch only that exception and say why.",
    "S112": "Handle or log the error. If skipping is right, catch only that exception and say why.",
    "copy-paste": "Move what they share into one function and call it from both places.",
    "unused-export": "Delete it if nothing uses it, drop `export` if only this file does, or put /** @public */ above it if a script loads it by path.",
    "ARG001": UNUSED, "ARG002": UNUSED,
    "no-empty": "Handle the error, or say in a comment why ignoring it is right.",
}


def report(command, file=None):
    """the JSON a linter prints, or writes to `file`"""
    run = subprocess.run(command, capture_output=True, text=True)
    try:
        return json.loads(file.read_text() if file else run.stdout)
    except (FileNotFoundError, json.JSONDecodeError):
        sys.exit(f"lint_ratchet: the linter did not run: {' '.join(command)}\n{run.stdout[-2000:]}{run.stderr[-2000:]}")


def lint(command, paths):
    """{file: {problem: [(size, line, message)]}} for what the linter reports, largest first"""
    out = report([*command, *paths])
    found = {}
    for d in out["diagnostics"] if isinstance(out, dict) else out:
        message, rule = d["message"], re.sub(r".*\((.*)\)", r"\1", d["code"] or "syntax-error")
        line = d["location"]["row"] if "location" in d else d["labels"][0]["span"]["line"]
        size = SIZE.search(message)
        name = re.search(r"`([^`]+)`", message)
        problem = f"{rule} {name[1] if name else '(anonymous)'}" if size else rule
        entry = (int(next(filter(None, size.groups()))) if size else 0, line, message)
        found.setdefault(os.path.relpath(d["filename"]), {}).setdefault(problem, []).append(entry)
    return {f: {p: sorted(v, reverse=True) for p, v in problems.items()} for f, problems in found.items()}


def copies(command):
    """like lint, for the copied blocks jscpd reports; each one counts for both files it is in"""
    with tempfile.TemporaryDirectory() as folder:
        out = report([*command, "--reporters", "json", "--output", folder], Path(folder, "jscpd-report.json"))
    found = {}
    for clone in out["duplicates"]:
        ends = clone["firstFile"], clone["secondFile"]
        for here, there in (ends, ends[::-1]):
            message = f"{clone['lines']} lines are also at {there['name']}:{there['start']}."
            found.setdefault(here["name"], {}).setdefault("copy-paste", []).append((clone["lines"], here["start"], message))
    return {f: {p: sorted(v, reverse=True) for p, v in problems.items()} for f, problems in found.items()}


def unused_exports(command):
    """like lint, for the exported names and types knip finds no import of"""
    return {issue["file"]: {f"unused-export {e['name']}": [(0, e["line"], f"nothing imports `{e['name']}`.")] for e in issue["exports"] + issue["types"]}
            for issue in report(command)["issues"]}


def worse(found, known):
    """one line for each problem that is new or larger than recorded"""
    for file, problems in sorted(found.items()):
        for problem, entries in sorted(problems.items()):
            before = known.get(file, {}).get(problem, [])
            for i, (size, line, message) in enumerate(entries):
                if i < len(before) and size <= before[i]:
                    continue
                was = f" (was {before[i]})" if i < len(before) else ""
                rule = problem.split()[0]
                # A problem without a size can't be told from its recorded neighbours, so every place is listed.
                where = f"{file}:{line}" if size or not before else ", ".join(f"{file}:{e[1]}" for e in entries) + f" ({len(before)} recorded)"
                yield f"{where} {rule}: {message}{was} {ADVICE.get(rule, '')}".rstrip()


def edited_file(config):
    """the file a PostToolUse call edited, relative to the root, when this check covers it"""
    path = json.load(sys.stdin).get("tool_input", {}).get("file_path")
    if not path or not path.endswith(tuple(config["extensions"])):
        return None
    path = os.path.relpath(os.path.realpath(path))
    covered = not path.startswith("..") and any(p == "." or path.startswith(p + "/") for p in config["paths"])
    return path if covered else None


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode not in ("", "--update", "--hook"):
        sys.exit(__doc__)
    config = json.loads(CONFIG.read_text())
    paths = config.get("paths", [])
    if mode == "--hook":
        file = edited_file(config)
        if file is None:
            return 0
        paths = [file]
    found = lint(config["command"], paths) if "command" in config else {}
    for name, check in {"copies": copies, "exports": unused_exports}.items():
        if name in config and mode != "--hook":
            for file, problems in check(config[name]).items():
                found.setdefault(file, {}).update(problems)
    first = "known" not in config
    problems = [] if first and mode == "--update" else list(worse(found, config.get("known", {})))
    if problems:
        print("lint_ratchet: this got worse:", *problems, sep="\n  ", file=sys.stderr)
        return 2 if mode == "--hook" else 1
    if mode == "--update":
        config["known"] = {f: {p: [e[0] for e in v] for p, v in sorted(ps.items())} for f, ps in sorted(found.items())}
        text = json.dumps(config, indent=1)
        CONFIG.write_text(re.sub(r"\[\s+([^\[\]{}]*?)\s+\]", lambda m: "[" + re.sub(r"\s*\n\s*", " ", m[1]) + "]", text) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
