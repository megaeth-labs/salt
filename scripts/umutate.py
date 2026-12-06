#!/usr/bin/env python3
"""Custom-operator mutation driver (universalmutator + comby) for the salt crate.

This is the engine for *custom operator packs* — the domain-specific complement
to cargo-mutants. Each pack lives under `mutants/operators/<name>/` with a
`manifest.toml` (see `mutants/operators/README.md` for the schema). The engine is pack-agnostic: it
runs whatever packs exist and feeds their results to the SAME shared gate that
cargo-mutants uses (`scripts/mutation_gate.py`), via the
caught/missed/timeout/unviable file contract (the `_adapt` step maps a mutant to
its stable id).

It uses universalmutator's `mutate` to GENERATE mutants but runs and classifies
them itself (`analyze`): a clean baseline is required first, `#[cfg(test)]` code
is excluded, and timeouts are reported separately rather than counted as caught.

Subcommands:

  plan [--diff <base>] [--packs a,b]
        Generate rules, resolve target files, generate the mutants, and print
        what WOULD be tested (counts + each mutant's stable id). Runs no tests
        and does not touch the working tree's tracked files. Use this to review
        operators before a real run.

  run  [--diff <base>] [--packs a,b] --output <dir>
        Full pipeline: generate -> mutate -> analyze (run the test command per
        mutant) -> write caught.txt/missed.txt/unviable.txt/timeout.txt into
        <dir>, ready for `mutation_gate.py report --results <dir>`.

In `--diff <base>` mode only files AND lines changed vs <base> are mutated
(the PR-gate scope); without it, every gate site in the crate is mutated.
"""
from __future__ import annotations

import argparse
import difflib
import fnmatch
import glob
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OPERATORS_DIR = ROOT / "mutants" / "operators"
DEFAULT_TEST_CMD = "cargo nextest run -p salt --no-default-features --features parallel"
ALLOWED_MANIFEST_KEYS = frozenset(
    {"name", "description", "targets", "rules", "match", "generator", "test_cmd", "build_cmd"}
)
ANALYZE_TIMEOUT = "600"  # seconds per mutant; generous for a full nextest run
# The baseline runs the unmutated test command once; on a cold runner that first
# run also pays the workspace's uncached build, which can exceed a single mutant's
# budget. Give it a larger allowance and report a timeout distinctly, so a slow
# cold build is not misdiagnosed as failing tests. (flyq, PR #143)
BASELINE_TIMEOUT = "1800"


def _run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, **kw)


def require_tools() -> None:
    # We use universalmutator's `mutate` to generate mutants but run/score them
    # ourselves (so we control the baseline check and timeout classification).
    missing = [t for t in ("mutate", "comby") if shutil.which(t) is None]
    if missing:
        sys.exit(
            f"missing required tools: {', '.join(missing)}\n"
            f"  mutate: `pip install universalmutator` (see scripts/umutate_setup.sh)\n"
            f"  comby: `paru -S comby-bin` (Arch) or `bash <(curl -sL get.comby.dev)`\n"
            f"see scripts/umutate_setup.sh."
        )


def validate_pack_manifest(manifest: Path, data: dict) -> dict:
    """Validate a pack manifest strictly so dead or malformed keys fail closed."""
    errors: list[str] = []
    unknown = sorted(set(data.keys()) - ALLOWED_MANIFEST_KEYS)
    if unknown:
        errors.append(f"unknown key(s): {', '.join(unknown)}")

    for req_str in ("name", "description", "rules"):
        val = data.get(req_str)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"missing or empty `{req_str}`")

    name = data.get("name")
    if isinstance(name, str) and name.strip() and name != manifest.parent.name:
        errors.append(f"`name` ({name!r}) must match pack directory ({manifest.parent.name!r})")

    targets = data.get("targets")
    if (
        not isinstance(targets, list)
        or not targets
        or not all(isinstance(t, str) and t.strip() for t in targets)
    ):
        errors.append("`targets` must be a non-empty list of non-empty strings")

    for opt_str in ("match", "generator", "test_cmd", "build_cmd"):
        if opt_str in data:
            val = data[opt_str]
            if not isinstance(val, str) or not val.strip():
                errors.append(f"`{opt_str}` must be a non-empty string when set")

    if isinstance(data.get("match"), str) and data["match"].strip():
        try:
            re.compile(data["match"])
        except re.error as err:
            errors.append(f"invalid regex in `match`: {err}")

    if isinstance(data.get("generator"), str) and data["generator"].strip():
        if not (manifest.parent / data["generator"]).is_file():
            errors.append(f"`generator` file not found: {data['generator']}")

    if errors:
        raise ValueError(f"invalid manifest {manifest}:\n" + "\n".join(f"- {e}" for e in errors))

    return data


def load_packs(
    selected: list[str] | None, operators_dir: Path | None = None
) -> list[dict]:
    if operators_dir is None:
        operators_dir = OPERATORS_DIR
    packs = []
    for manifest in sorted(operators_dir.glob("*/manifest.toml")):
        data = validate_pack_manifest(
            manifest, tomllib.loads(manifest.read_text(encoding="utf-8"))
        )
        data["_dir"] = manifest.parent
        if selected and data.get("name") not in selected:
            continue
        packs.append(data)
    if selected:
        found = {p.get("name") for p in packs}
        for name in selected:
            if name not in found:
                sys.exit(f"no operator pack named '{name}' under {operators_dir}")
    return packs


def ensure_rules(pack: dict) -> Path:
    """Run the pack's generator (if any) and return the rules file path."""
    pdir: Path = pack["_dir"]
    rules = pdir / pack["rules"]
    if "generator" in pack:
        gen = pdir / pack["generator"]
        r = _run([sys.executable, str(gen), "--output", str(rules)])
        if r.returncode != 0:
            sys.exit(f"[{pack['name']}] generator failed:\n{r.stderr}")
    if not rules.exists():
        sys.exit(f"[{pack['name']}] rules file not found: {rules}")
    return rules


def changed_files_and_lines(base: str) -> tuple[set[str], dict[str, set[int]]]:
    """Parse `git diff --unified=0 <base>...HEAD` into changed files and the set
    of new-side line numbers per file (the lines the PR added/modified)."""
    r = _run(["git", "diff", "--unified=0", "--no-color", f"{base}...HEAD", "--",
              "salt/src/**"])
    if r.returncode != 0:
        sys.exit(f"git diff failed:\n{r.stderr}")
    files: set[str] = set()
    lines: dict[str, set[int]] = {}
    cur: str | None = None
    hunk = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for ln in r.stdout.splitlines():
        if ln.startswith("+++ b/"):
            cur = ln[6:]
            files.add(cur)
            lines.setdefault(cur, set())
        elif cur and (m := hunk.match(ln)):
            start, count = int(m.group(1)), int(m.group(2) or "1")
            # A pure-deletion hunk has new-side `+N,0` (count == 0): it adds no
            # new line, so contribute nothing. (A single-line add omits the count
            # entirely -> defaulted to 1 above.)
            for i in range(start, start + count):
                lines[cur].add(i)
    return files, lines


def resolve_targets(
    pack: dict,
    changed: set[str] | None,
    files_glob: str | None = None,
    root: Path = ROOT,
) -> list[str]:
    cand: set[str] = set()
    for pat in pack.get("targets", []):
        cand.update(glob.glob(pat, root_dir=str(root), recursive=True))
    cand = {f for f in cand if f.endswith(".rs") and (root / f).is_file()}
    if changed is not None:
        cand &= changed
    if files_glob:
        cand = {f for f in cand if fnmatch.fnmatch(f, files_glob)}
    match = pack.get("match")
    if match:
        rx = re.compile(match)
        cand = {f for f in cand if rx.search((root / f).read_text(errors="ignore"))}
    return sorted(cand)


def generate_mutants(pack: dict, rules: Path, src: str, mutant_dir: Path,
                     allowed_lines: set[int] | None) -> None:
    mutant_dir.mkdir(parents=True, exist_ok=True)
    if allowed_lines is not None and not allowed_lines:
        return  # diff mode, but nothing changed in this file
    # `--only <rules>` restricts to our pack's rules (no default language rules).
    # The rules path is absolute and contains ".rules", so universalmutator's
    # built-in lookup fails and it falls back to opening the file directly.
    #
    # We do NOT use universalmutator's `--lines` for diff scoping: in comby mode
    # its line filter compares against comby's byte-offset range (not line
    # numbers), so it silently drops every mutant. Instead we generate all mutants
    # and prune by the actual changed line, detected the same way the adapter does.
    cmd = ["mutate", src, "--only", str(rules), "--comby", "--noCheck",
           "--mutantDir", str(mutant_dir)]
    r = _run(cmd)
    if r.returncode != 0:
        sys.exit(f"[{pack['name']}] mutate failed on {src}:\n{r.stderr}\n{r.stdout}")
    # Prune: drop mutants in #[cfg(test)] code (always — mutating test assertions
    # is meaningless and would score test edits as production gaps) and, in diff
    # mode, drop mutants outside the PR's changed lines.
    test_lines = _test_line_ranges((ROOT / src).read_text(errors="ignore"))
    for m in list(mutant_dir.glob("*")):
        if not m.is_file():
            continue
        change = _first_change(ROOT / src, m)
        line = change[0] if change else None
        if (line is None
                or line in test_lines
                or (allowed_lines is not None and line not in allowed_lines)):
            m.unlink()


def _rust_code_line(
    line: str, block_comment_depth: int, raw_str_hashes: int | None
) -> tuple[str, int, int | None]:
    """Return `line` with Rust comments and string/char literals stripped."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if raw_str_hashes is not None:
            end_delim = '"' + "#" * raw_str_hashes
            pos = line.find(end_delim, i)
            if pos == -1:
                return "".join(out), block_comment_depth, raw_str_hashes
            i = pos + len(end_delim)
            raw_str_hashes = None
            continue
        if block_comment_depth > 0:
            if line[i : i + 2] == "/*":
                block_comment_depth += 1
                i += 2
            elif line[i : i + 2] == "*/":
                block_comment_depth -= 1
                i += 2
            else:
                i += 1
            continue
        if line[i : i + 2] == "//":
            break
        if line[i : i + 2] == "/*":
            block_comment_depth += 1
            i += 2
            continue
        # Raw string literal: r"...", r#"..."#, br"...", br#"..."#
        if line[i] in ("r", "b") and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
            rm = re.match(r'b?r(#*)"', line[i:])
            if rm:
                raw_str_hashes = len(rm.group(1))
                i += rm.end()
                continue
        if line[i] == '"':
            i += 1
            while i < n:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        # Char literal (distinguished from lifetimes like `'a` / `'de`).
        if line[i] == "'" and i + 1 < n:
            if line[i + 1] == "\\":
                end = line.find("'", i + 2)
                if end != -1:
                    i = end + 1
                    continue
            elif i + 2 < n and line[i + 2] == "'":
                i += 3
                continue
        out.append(line[i])
        i += 1
    return "".join(out), block_comment_depth, raw_str_hashes


def _test_line_ranges(text: str) -> set[int]:
    """1-based line numbers inside `#[cfg(test)]` / `#[test]` items.

    Stops the forward scan on a top-level `;` before `{`, so out-of-line
    declarations such as `#[cfg(test)] mod test_utils;` only mark the attribute
    and declaration lines and never swallow subsequent production items.
    """
    lines = text.splitlines()
    n = len(lines)
    code_lines: list[str] = []
    bc_depth = 0
    raw_hashes: int | None = None
    for ln in lines:
        code, bc_depth, raw_hashes = _rust_code_line(ln, bc_depth, raw_hashes)
        code_lines.append(code)

    test: set[int] = set()
    i = 0
    while i < n:
        s = code_lines[i].strip()
        if s.startswith("#[cfg(test)]") or s.startswith("#[test]"):
            j = i
            paren_depth = 0
            bracket_depth = 0
            found_semi = False
            found_brace = False
            while j < n:
                for ch in code_lines[j]:
                    if ch == "(":
                        paren_depth += 1
                    elif ch == ")":
                        paren_depth = max(0, paren_depth - 1)
                    elif ch == "[":
                        bracket_depth += 1
                    elif ch == "]":
                        bracket_depth = max(0, bracket_depth - 1)
                    elif paren_depth == 0 and bracket_depth == 0:
                        if ch == ";":
                            found_semi = True
                            break
                        if ch == "{":
                            found_brace = True
                            break
                if found_semi or found_brace:
                    break
                j += 1
            if found_semi:
                for ln in range(i + 1, j + 2):  # 1-based, inclusive of i..j
                    test.add(ln)
                i = j + 1
                continue
            if not found_brace:
                test.add(i + 1)
                i += 1
                continue
            depth, k, started = 0, j, False
            while k < n:
                depth += code_lines[k].count("{") - code_lines[k].count("}")
                started = started or "{" in code_lines[k]
                if started and depth <= 0:
                    break
                k += 1
            for ln in range(i + 1, min(k + 2, n + 1)):  # 1-based, inclusive of i..k
                test.add(ln)
            i = k + 1
            continue
        i += 1
    return test


def _ascii(s: str) -> str:
    # comby mode rewrites the file from an ASCII-normalized source, so we must
    # normalize the original the same way before diffing — otherwise non-ASCII
    # chars in comments (×, ≠, …) show up as spurious "changes".
    return s.encode("ascii", "ignore").decode()


def _first_change(src_path: Path, mutant_path: Path) -> tuple[int, str, str] | None:
    """Return (1-based line, before, after) of the first differing line."""
    a = [_ascii(l) for l in src_path.read_text(errors="ignore").splitlines()]
    b = [_ascii(l) for l in mutant_path.read_text(errors="ignore").splitlines()]
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            before = a[i1].strip() if i1 < len(a) else ""
            after = b[j1].strip() if j1 < len(b) else ""
            return (i1 + 1, before, after)
    return None


def _adapt(pack: dict, src: str, mutant_basename: str, mutant_dir: Path,
           allowed_lines: set[int] | None) -> str | None:
    """Map one universalmutator mutant file to a stable, gate-format id line.

    Returns `<file>:<line>:1: <pack> <before> -> <after>` or None if the mutant
    falls outside the diff scope (belt-and-suspenders alongside --lines)."""
    mpath = mutant_dir / mutant_basename
    if not mpath.exists():
        return None
    change = _first_change(ROOT / src, mpath)
    if change is None:
        return None
    line, before, after = change
    if allowed_lines is not None and line not in allowed_lines:
        return None
    return f"{src}:{line}:1: {pack['name']} {before} -> {after}"


def _run_test(test_cmd: str, timeout: str = ANALYZE_TIMEOUT) -> str:
    """Run the test command from the repo root; return 'fail' (non-zero exit, the
    mutant is caught), 'ok' (exit 0, the mutant survived), or 'timeout'."""
    p = subprocess.Popen(test_cmd, cwd=ROOT, shell=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    try:
        return "fail" if p.wait(timeout=float(timeout)) != 0 else "ok"
    except subprocess.TimeoutExpired:
        os.killpg(os.getpgid(p.pid), signal.SIGKILL)  # kill the whole cargo group
        p.wait()
        return "timeout"


def _compiles(build_cmd: str) -> bool:
    """True if the mutated tree builds. A mutant that fails to compile is
    *unviable* (an out-of-scope symbol swap, a type error) — not a killed test —
    the same distinction cargo-mutants draws. Comby operators readily produce
    these: e.g. `<< BUCKET_SLOT_BITS ==> << BUCKET_ID_BITS` is unviable in a file
    that doesn't import BUCKET_ID_BITS. Packs opt in by declaring `build_cmd`;
    without it the check is skipped, so a build failure would instead surface as
    a non-zero test exit and be miscounted as caught."""
    return subprocess.run(build_cmd, cwd=ROOT, shell=True,
                          stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode == 0


def baseline_status(test_cmd: str) -> str:
    """Classify the test command on the UNMUTATED tree as 'ok'/'fail'/'timeout'.

    A non-'ok' baseline makes every mutant look 'caught', so the run is
    meaningless. Uses the larger BASELINE_TIMEOUT so a cold build times out
    distinctly instead of being misread as a test failure."""
    return _run_test(test_cmd, timeout=BASELINE_TIMEOUT)


def analyze(pack: dict, src: str, mutant_dir: Path) -> tuple[list, list, list, list]:
    """Swap each mutant into `src`, classify it as caught / survived / timed-out
    / unviable, and always restore the original file.

    When the pack declares a `build_cmd`, a mutant that fails it is unviable and
    its test run is skipped (it would only fail the test command's own build
    phase and be miscounted as caught). Otherwise the `test_cmd` exit decides:
    non-zero is caught, zero is a survivor, a hang is a timeout. We run this
    ourselves rather than via `analyze_mutants` so we (a) control the baseline
    and (b) separate timeouts and unviables, which it would both fold into
    'killed'."""
    src_path = ROOT / src
    original = src_path.read_text()
    test_cmd = pack.get("test_cmd", DEFAULT_TEST_CMD)
    build_cmd = pack.get("build_cmd")
    caught, survived, timed_out, unviable = [], [], [], []
    bucket = {"fail": caught, "ok": survived, "timeout": timed_out}
    try:
        for m in sorted(p for p in mutant_dir.glob("*") if p.is_file()):
            src_path.write_text(m.read_text())
            if build_cmd and not _compiles(build_cmd):
                unviable.append(m.name)
                continue
            bucket[_run_test(test_cmd)].append(m.name)
    finally:
        src_path.write_text(original)
    return caught, survived, timed_out, unviable


def cmd_plan(args) -> int:
    require_tools()
    packs = load_packs(args.packs)
    changed_files = changed_lines = None
    if args.diff:
        changed_files, changed_lines = changed_files_and_lines(args.diff)
    total = 0
    with tempfile.TemporaryDirectory() as tmp:
        for pack in packs:
            rules = ensure_rules(pack)
            targets = resolve_targets(pack, changed_files, args.files)
            print(
                f"\n## pack '{pack['name']}' — {len(targets)} target file(s): "
                f"{pack['description']}"
            )
            for src in targets:
                md = Path(tmp) / pack["name"] / src.replace("/", "_")
                allowed = changed_lines.get(src) if changed_lines is not None else None
                generate_mutants(pack, rules, src, md, allowed)
                ids = []
                for m in sorted(md.glob("*")):
                    if m.is_file():
                        a = _adapt(pack, src, m.name, md, allowed)
                        if a:
                            ids.append(a)
                total += len(ids)
                if ids:
                    print(f"  {src}: {len(ids)} mutant(s)")
                    for i in ids:
                        print(f"      {i}")
    print(f"\n=== {total} mutant(s) would be tested ===")
    return 0


def cmd_run(args) -> int:
    require_tools()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    caught, missed, timeouts, unviable = [], [], [], []
    result_files = (("caught.txt", caught), ("missed.txt", missed),
                    ("timeout.txt", timeouts), ("unviable.txt", unviable))

    def flush() -> None:
        # Persist after every source file so a job that hits its wall-clock limit
        # mid-sweep keeps the results computed so far instead of leaving an empty
        # directory for the artifact upload. (flyq, PR #143)
        for name, items in result_files:
            (out / name).write_text("\n".join(items) + ("\n" if items else ""))

    packs = load_packs(args.packs)
    changed_files = changed_lines = None
    if args.diff:
        changed_files, changed_lines = changed_files_and_lines(args.diff)

    # Baseline check, run lazily: a test command must pass on the unmutated tree
    # before we trust any of its mutants, but we only pay for it once there is
    # actually a mutant to analyze (most PRs change no gate, so skip it then).
    baselined: set[str] = set()

    def ensure_baseline(tc: str) -> None:
        if tc in baselined:
            return
        status = baseline_status(tc)
        if status == "timeout":
            sys.exit(
                f"baseline timed out after {BASELINE_TIMEOUT}s on the unmutated tree: `{tc}`\n"
                f"this is a slow/cold build, not a test failure — warm the test "
                f"binaries (`cargo nextest run ... --no-run`) first, or raise BASELINE_TIMEOUT."
            )
        if status != "ok":
            sys.exit(
                f"baseline failed on the unmutated tree: `{tc}`\n"
                f"fix the failing tests before running mutation analysis "
                f"(otherwise every mutant is falsely 'caught')."
            )
        baselined.add(tc)

    with tempfile.TemporaryDirectory() as tmp:
        for pack in packs:
            rules = ensure_rules(pack)
            for src in resolve_targets(pack, changed_files, args.files):
                md = Path(tmp) / pack["name"] / src.replace("/", "_")
                allowed = changed_lines.get(src) if changed_lines is not None else None
                generate_mutants(pack, rules, src, md, allowed)
                if not any(p.is_file() for p in md.glob("*")):
                    continue
                ensure_baseline(pack.get("test_cmd", DEFAULT_TEST_CMD))
                c, s, t, u = analyze(pack, src, md)
                for names, sink in ((c, caught), (s, missed), (t, timeouts), (u, unviable)):
                    for name in names:
                        a = _adapt(pack, src, name, md, allowed)
                        if a:
                            sink.append(a)
                flush()

    flush()  # also emits the (empty) result files when no mutant was produced
    print(f"caught: {len(caught)}  missed: {len(missed)}  timeout: {len(timeouts)}  "
          f"unviable: {len(unviable)}  -> {out}")
    print(f"score with: python3 scripts/mutation_gate.py report --results {out} "
          f"--suppressions mutants/suppressions.toml")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--diff", metavar="BASE", help="scope to files+lines changed vs BASE")
        sp.add_argument("--packs", type=lambda s: s.split(","), default=None,
                        help="comma-separated pack names (default: all)")
        sp.add_argument("--files", metavar="GLOB", default=None,
                        help="further restrict target files to those matching GLOB")

    pp = sub.add_parser("plan", help="show what would be mutated; run no tests")
    common(pp)
    pp.set_defaults(func=cmd_plan)

    pr = sub.add_parser("run", help="run the full pipeline and write gate results")
    common(pr)
    pr.add_argument("--output", required=True, help="results dir for mutation_gate.py")
    pr.set_defaults(func=cmd_run)

    args = p.parse_args()
    try:
        return args.func(args)
    except ValueError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
