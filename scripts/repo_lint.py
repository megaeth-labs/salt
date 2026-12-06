#!/usr/bin/env python3
"""Executable repository invariant linter for SALT.

Replaces unstructured review/tooling prose with mechanical CI checks:
  1. Bash 3.2 portability (stock macOS /bin/bash): static checks for bash >= 4
     constructs and nounset-safe empty array expansions under `set -u`, plus
     host `/bin/bash -n` syntax validation (bash 3.2 on macOS, bash 5 on Linux CI).
  2. No dead configuration: strict schema validation for operator pack
     manifests, mutation suppressions, live `.cargo/mutants.toml` exclude globs,
     and CI pack matrix sync.
  3. Comby rule hygiene: valid `PATTERN ==> REPLACEMENT` syntax, bound holes,
     boundary anchoring around prefix/suffix constant collisions, and live comby
     match/rewrite checks (fail-closed with `--require-comby`).
  4. Hand-rolled serde/codec coverage: every manual Serialize/Deserialize/
     Compact impl or local `#[serde(*with = ...)]` in production `salt/src/`
     must be registered in `salt/tests/serde_roundtrip.rs` AND exercised inside
     a `#[test]` function body.
  5. Stale local doc references and (with `--check-markdown-doctests`) uncompiled
     ignore fences in rustdoc-included markdown files.
"""
from __future__ import annotations

import argparse
import glob
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import mutation_gate  # noqa: E402
import umutate  # noqa: E402

# ---------------------------------------------------------------------------
# 1. Bash 3.2 portability lint
# ---------------------------------------------------------------------------

_BASH4_OPERATOR_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\|&"), "bash >= 4 pipe-stderr operator (`|&`)"),
    (re.compile(r"&>>"), "bash >= 4 append-both redirect (`&>>`)"),
    (re.compile(r";;&|;&"), "bash >= 4 case fallthrough (`;&` / `;;&`)"),
    (
        re.compile(r"\[\[(?:(?!\]\]).)*?[\s!(]-v\s"),
        "bash >= 4.2 conditional unary test (`[[ -v ... ]]`)",
    ),
    (
        re.compile(r"\b(EPOCHSECONDS|EPOCHREALTIME|BASH_XTRACEFD)\b"),
        "bash >= 4/5 special variable",
    ),
]

_BASH4_PARAM_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?:\[[@*]\])?(?:,,|\^\^|,|\^)(?:[^}:-][^}]*)?\}$"
        ),
        "bash >= 4 case-modification expansion (`${var,,}` / `${var^^}`)",
    ),
    (
        re.compile(r"^\$\{#?[A-Za-z_][A-Za-z0-9_]*\[\s*-[0-9]+\s*\]"),
        "bash >= 4.2 negative array subscript (`${arr[-1]}`)",
    ),
    (
        re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]+\])?@[^}]+\}$"),
        "bash >= 4.4 parameter transformation (`${var@...}`)",
    ),
]

_BASH4_SHOPT_OPTIONS = frozenset(
    {
        "assoc_expand_once",
        "autocd",
        "checkjobs",
        "direxpand",
        "dirspell",
        "globasciiranges",
        "globstar",
        "inherit_errexit",
        "lastpipe",
        "localvar_inherit",
        "localvar_unset",
        "progcomp_alias",
    }
)

_SHELL_KEYWORDS = frozenset({"if", "then", "elif", "else", "do", "while", "until", "!", "time"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_BARE_ARRAY_EXPANSION = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\[[@*]\]\}$")
_CMD_SPLIT_RE = re.compile(r"&&|\|\||[;|&(){}]|\$\(")


def _strip_shell_comment(line: str) -> str:
    """Strip an unquoted `# ...` comment from a shell line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace() or line[idx - 1] in ";|&(":
                return line[:idx]
    return line


def _strip_shell_quotes(line: str) -> str:
    """Blank single- and double-quoted literal contents while preserving `$(...)`."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            out.append("''")
            i += 1
            while i < n and line[i] != "'":
                i += 1
            if i < n:
                i += 1
            continue
        if ch == '"':
            out.append('""')
            i += 1
            while i < n:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == '"':
                    i += 1
                    break
                # Keep command substitutions inside double quotes visible to
                # command-level bash 4 checks (e.g. `x="$(wait -n)"`).
                if line[i : i + 2] == "$(" and line[i : i + 3] != "$((":
                    start = i
                    depth = 1
                    j = i + 2
                    sub_single = False
                    sub_double = False
                    while j < n and depth > 0:
                        c = line[j]
                        if c == "\\" and not sub_single:
                            j += 2
                            continue
                        if c == "'" and not sub_double:
                            sub_single = not sub_single
                        elif c == '"' and not sub_single:
                            sub_double = not sub_double
                        elif not sub_single and not sub_double:
                            if c == "(":
                                depth += 1
                            elif c == ")":
                                depth -= 1
                        j += 1
                    out.append(" " + _strip_shell_quotes(line[start + 2 : j - 1]) + " ")
                    i = j
                    continue
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _detect_heredoc(code: str) -> tuple[str, bool, bool] | None:
    """Detect a heredoc redirection outside quotes and arithmetic `(( ... ))`.

    Returns `(delimiter, strip_tabs, is_quoted)` or `None`.
    """
    i = 0
    n = len(code)
    in_single = False
    in_double = False
    arith_depth = 0
    while i < n:
        ch = code[i]
        if ch == "\\" and not in_single:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and not in_double:
            if code[i : i + 2] == "((":
                arith_depth += 1
                i += 2
                continue
            if code[i : i + 2] == "))" and arith_depth > 0:
                arith_depth -= 1
                i += 2
                continue
            if arith_depth == 0:
                if code[i : i + 3] == "<<<":
                    i += 3
                    continue
                if code[i : i + 2] == "<<":
                    j = i + 2
                    strip_tabs = False
                    if j < n and code[j] == "-":
                        strip_tabs = True
                        j += 1
                    while j < n and code[j] in " \t":
                        j += 1
                    if j >= n:
                        return None
                    if code[j] in ("'", '"'):
                        quote = code[j]
                        end = code.find(quote, j + 1)
                        if end != -1 and end > j + 1:
                            return code[j + 1 : end], strip_tabs, True
                    elif code[j] == "\\":
                        m = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)", code[j + 1 :])
                        if m:
                            return m.group(1), strip_tabs, True
                    else:
                        m = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)", code[j:])
                        if m:
                            return m.group(1), strip_tabs, False
                    i = j
                    continue
        i += 1
    return None


def _extract_param_expansions(line: str) -> tuple[list[str], list[str]]:
    """Return `(top_level, all_expansions)` of `${...}` outside single quotes.

    Tracks both single and double quote state so an apostrophe inside double
    quotes (e.g. `echo "don't fail ${arr[@]}"`) never suppresses expansion checks.
    """
    top_level: list[str] = []
    all_expansions: list[str] = []
    i = 0
    n = len(line)
    in_single = False
    in_double = False
    while i < n:
        ch = line[i]
        if ch == "\\" and not in_single:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and ch == "$" and i + 1 < n and line[i + 1] == "{":
            # Each stack frame holds [start_index, inner_single, inner_double].
            frames: list[list[int | bool]] = [[i, False, False]]
            j = i + 2
            while j < n and frames:
                c = line[j]
                cur_single = bool(frames[-1][1])
                cur_double = bool(frames[-1][2])
                if c == "\\" and not cur_single:
                    j += 2
                    continue
                if c == "'" and not cur_double:
                    frames[-1][1] = not cur_single
                    j += 1
                    continue
                if c == '"' and not cur_single:
                    frames[-1][2] = not cur_double
                    j += 1
                    continue
                if not cur_single and c == "$" and j + 1 < n and line[j + 1] == "{":
                    frames.append([j, False, False])
                    j += 2
                    continue
                if not cur_single and not cur_double and c == "}":
                    start = int(frames.pop()[0])
                    expr = line[start : j + 1]
                    all_expansions.append(expr)
                    if not frames:
                        top_level.append(expr)
                    j += 1
                    continue
                j += 1
            if not frames:
                i = j
                continue
        i += 1
    return top_level, all_expansions


def _split_shell_commands(unquoted: str) -> list[list[str]]:
    """Split an unquoted shell line into simple commands (token lists)."""
    commands: list[list[str]] = []
    for seg in _CMD_SPLIT_RE.split(unquoted):
        tokens = seg.split()
        while tokens and tokens[0] in _SHELL_KEYWORDS:
            tokens.pop(0)
        while tokens and _ENV_ASSIGN_RE.match(tokens[0]):
            tokens.pop(0)
        if tokens:
            commands.append(tokens)
    return commands


def _update_nounset(commands: list[list[str]], nounset: bool) -> bool:
    """Update nounset state from `set -u` / `set +u` / `set -o nounset` commands."""
    for tokens in commands:
        if tokens[0] != "set":
            continue
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in ("--", "-"):
                break
            if tok == "-o":
                if idx + 1 < len(tokens) and tokens[idx + 1] == "nounset":
                    nounset = True
                idx += 2
                continue
            if tok == "+o":
                if idx + 1 < len(tokens) and tokens[idx + 1] == "nounset":
                    nounset = False
                idx += 2
                continue
            if re.fullmatch(r"-[a-zA-Z]+", tok):
                if "u" in tok[1:]:
                    nounset = True
                idx += 1
                continue
            if re.fullmatch(r"\+[a-zA-Z]+", tok):
                if "u" in tok[1:]:
                    nounset = False
                idx += 1
                continue
            break
    return nounset


def _lint_shell_command_bash4(tokens: list[str], label: str, lineno: int) -> list[str]:
    """Check one simple command (from unquoted code) for bash >= 4 constructs."""
    errors: list[str] = []
    cmd = tokens[0]
    if cmd in {"mapfile", "readarray"}:
        errors.append(f"{label}:{lineno}: disallowed bash >= 4 builtin (`mapfile`/`readarray`)")
        return errors
    if cmd == "coproc":
        errors.append(f"{label}:{lineno}: disallowed bash >= 4 keyword (`coproc`)")
        return errors
    if cmd in {"declare", "local", "typeset"}:
        for tok in tokens[1:]:
            if tok == "--":
                break
            if re.fullmatch(r"[-+][a-zA-Z]+", tok):
                if tok.startswith("-") and any(ch in tok[1:] for ch in "Anlug"):
                    errors.append(
                        f"{label}:{lineno}: disallowed bash >= 4 variable attribute "
                        f"(`-A`/`-n`/`-l`/`-u`/`-g` in `{cmd} {tok}`)"
                    )
                    break
            else:
                break
        return errors
    if cmd == "wait":
        for tok in tokens[1:]:
            if tok == "--":
                break
            if re.fullmatch(r"-[a-zA-Z]+", tok):
                if "n" in tok[1:]:
                    errors.append(f"{label}:{lineno}: disallowed bash >= 4.3 `wait -n`")
                    break
            else:
                break
        return errors
    if cmd == "read":
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--":
                break
            if not re.fullmatch(r"-[a-zA-Z]+", tok):
                break
            flags = tok[1:]
            if "i" in flags:
                errors.append(f"{label}:{lineno}: disallowed bash >= 4.0 `read -i`")
                break
            # Skip option argument when the last flag in a cluster takes one.
            if flags[-1] in "aptunNd":
                idx += 2
            else:
                idx += 1
        return errors
    if cmd == "shopt":
        if "-s" in tokens[1:]:
            bad_opts = [t for t in tokens[1:] if t in _BASH4_SHOPT_OPTIONS]
            if bad_opts:
                errors.append(
                    f"{label}:{lineno}: disallowed bash >= 4 `shopt -s` option(s): "
                    f"{', '.join(bad_opts)}"
                )
        return errors
    return errors


def _lint_param_expansions(
    line: str, nounset: bool, label: str, lineno: int
) -> list[str]:
    errors: list[str] = []
    top_level, all_expansions = _extract_param_expansions(line)
    for expr in all_expansions:
        for pattern, desc in _BASH4_PARAM_PATTERNS:
            if pattern.match(expr):
                errors.append(f"{label}:{lineno}: disallowed {desc}: `{expr}`")
    if nounset:
        for expr in top_level:
            if _BARE_ARRAY_EXPANSION.match(expr):
                errors.append(
                    f"{label}:{lineno}: unguarded array expansion `{expr}` under `set -u` "
                    "(bash <= 4.3 treats empty arrays as unbound; use "
                    '`${arr[@]+"${arr[@]}"}`)'
                )
    return errors


def lint_bash32_source(text: str, label: str) -> list[str]:
    """Statically lint a bash script for stock macOS bash 3.2 compatibility."""
    errors: list[str] = []
    lines = text.splitlines()
    nounset = False
    heredoc: tuple[str, bool, bool] | None = None

    for lineno, raw in enumerate(lines, 1):
        if heredoc is not None:
            delim, strip_tabs, is_quoted = heredoc
            candidate = raw.lstrip("\t") if strip_tabs else raw
            if candidate == delim:
                heredoc = None
                continue
            if not is_quoted:
                errors.extend(_lint_param_expansions(raw, nounset, label, lineno))
            continue

        code = _strip_shell_comment(raw)
        if not code.strip():
            continue

        hd = _detect_heredoc(code)
        if hd is not None:
            heredoc = hd

        unquoted = _strip_shell_quotes(code)
        for pattern, desc in _BASH4_OPERATOR_PATTERNS:
            if pattern.search(unquoted):
                errors.append(f"{label}:{lineno}: disallowed {desc}")

        commands = _split_shell_commands(unquoted)
        nounset = _update_nounset(commands, nounset)
        for tokens in commands:
            errors.extend(_lint_shell_command_bash4(tokens, label, lineno))

        errors.extend(_lint_param_expansions(code, nounset, label, lineno))

    return errors


def check_bash32(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    bash_bin = "/bin/bash" if Path("/bin/bash").is_file() else shutil.which("bash")
    scripts_dir = root / "scripts"
    if not scripts_dir.is_dir():
        return errors

    for script in sorted(scripts_dir.glob("*.sh")):
        rel = str(script.relative_to(root))
        text = script.read_text(encoding="utf-8")
        errors.extend(lint_bash32_source(text, rel))
        if bash_bin:
            res = subprocess.run([bash_bin, "-n", str(script)], text=True, capture_output=True)
            if res.returncode != 0:
                errors.append(f"{rel}: `{bash_bin} -n` failed: {res.stderr.strip()}")
    return errors


# ---------------------------------------------------------------------------
# 2. Configuration & schema checks
# ---------------------------------------------------------------------------


def _extract_matrix_packs(yml_text: str) -> set[str] | None:
    """Extract `pack` matrix entries from workflow YAML (flow list or block sequence)."""
    lines = yml_text.splitlines()
    # Prefer scoping to the `spec-gate-sweep:` job block when present.
    start_idx = 0
    end_idx = len(lines)
    for idx, ln in enumerate(lines):
        m = re.match(r"^([ \t]*)spec-gate-sweep:\s*(?:#.*)?$", ln)
        if m:
            job_indent = len(m.group(1))
            start_idx = idx + 1
            for k in range(start_idx, len(lines)):
                if lines[k].strip() and not lines[k].lstrip().startswith("#"):
                    cur_indent = len(lines[k]) - len(lines[k].lstrip(" \t"))
                    if cur_indent <= job_indent:
                        end_idx = k
                        break
            break

    section = lines[start_idx:end_idx]
    for idx, ln in enumerate(section):
        m = re.match(r"^([ \t]*)pack:[ \t]*(.*)$", ln)
        if not m:
            continue
        base_indent = len(m.group(1))
        rest = _strip_shell_comment(m.group(2)).strip()
        # Inline flow list: `pack: [trie, canon, endian]`
        if rest.startswith("["):
            fm = re.match(r"^\[([^\]]*)\]", rest)
            if not fm:
                return None
            return {p.strip().strip("'\"") for p in fm.group(1).split(",") if p.strip()}
        # Block sequence:
        #   pack:
        #     - trie
        #     - canon
        if rest == "":
            packs: set[str] = set()
            for nxt in section[idx + 1 :]:
                stripped = nxt.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                cur_indent = len(nxt) - len(nxt.lstrip(" \t"))
                if cur_indent <= base_indent:
                    break
                bm = re.match(r"^-\s+(.+)$", stripped)
                if not bm:
                    break
                val = _strip_shell_comment(bm.group(1)).strip().strip("'\"")
                if val:
                    packs.add(val)
            return packs if packs else None
    return None


def check_configs(root: Path = ROOT) -> list[str]:
    errors: list[str] = []

    # 1. Operator pack manifests
    ops_dir = root / "mutants" / "operators"
    pack_names: set[str] = set()
    if ops_dir.is_dir():
        for manifest in sorted(ops_dir.glob("*/manifest.toml")):
            try:
                data = umutate.validate_pack_manifest(
                    manifest, tomllib.loads(manifest.read_text(encoding="utf-8"))
                )
            except (ValueError, tomllib.TOMLDecodeError) as err:
                errors.append(str(err))
                continue
            pack_names.add(data["name"])
            rules_path = manifest.parent / data["rules"]
            if "generator" not in data and not rules_path.is_file():
                errors.append(f"{manifest.relative_to(root)}: rules file missing: {data['rules']}")
            matched = umutate.resolve_targets(data, None, root=root)
            if not matched:
                errors.append(
                    f"{manifest.relative_to(root)}: `targets` matched zero `.rs` files"
                )

    # 2. CI spec-gate-sweep pack matrix sync (supports flow list and block sequence)
    mutation_yml = root / ".github" / "workflows" / "mutation.yml"
    if mutation_yml.is_file() and pack_names:
        yml_text = mutation_yml.read_text(encoding="utf-8")
        ci_packs = _extract_matrix_packs(yml_text)
        if ci_packs is None:
            errors.append(".github/workflows/mutation.yml: missing `spec-gate-sweep` pack matrix")
        elif ci_packs != pack_names:
            errors.append(
                ".github/workflows/mutation.yml: spec-gate-sweep matrix "
                f"{sorted(ci_packs)} != operator packs {sorted(pack_names)}"
            )

    # 3. Suppressions schema + referenced file & pinned line existence
    suppressions_path = root / "mutants" / "suppressions.toml"
    if suppressions_path.is_file():
        try:
            fn_sups, line_sups = mutation_gate.load_suppressions(suppressions_path)
            for sup in fn_sups + line_sups:
                target = root / sup.file
                if not target.is_file():
                    errors.append(
                        f"mutants/suppressions.toml: referenced file not found: {sup.file}"
                    )
                elif sup.line is not None:
                    n_lines = len(target.read_text(encoding="utf-8").splitlines())
                    if sup.line > n_lines:
                        errors.append(
                            f"mutants/suppressions.toml: pinned line {sup.line} exceeds "
                            f"{sup.file} ({n_lines} lines)"
                        )
        except (ValueError, tomllib.TOMLDecodeError) as err:
            errors.append(str(err))

    # 4. .cargo/mutants.toml TOML parse + live exclude_globs
    # (cargo-mutants enforces `deny_unknown_fields` on keys itself; no brittle
    # hardcoded key allowlist here.)
    cargo_mutants = root / ".cargo" / "mutants.toml"
    if cargo_mutants.is_file():
        try:
            cfg = tomllib.loads(cargo_mutants.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as err:
            errors.append(f".cargo/mutants.toml: invalid TOML: {err}")
        else:
            for pat in cfg.get("exclude_globs", []):
                if not glob.glob(pat, root_dir=str(root), recursive=True):
                    errors.append(
                        f".cargo/mutants.toml: dead exclude_glob matches nothing: {pat}"
                    )

    return errors


# ---------------------------------------------------------------------------
# 3. Rust comment stripper & shared production-file filter
# ---------------------------------------------------------------------------


def _is_test_source(rs_file: Path, src_dir: Path) -> bool:
    if rs_file.name in {"fuzz.rs", "test_utils.rs"}:
        return True
    rel_parts = rs_file.relative_to(src_dir).parts
    return any(part == "tests" or part.endswith("_tests") for part in rel_parts)


def _strip_rust_comments(text: str, blank_strings: bool = False) -> str:
    """Strip `//` and nested `/* ... */` comments from Rust source, preserving newlines.

    When `blank_strings` is True, string/raw-string/char literal contents are
    replaced with spaces so braces or keywords inside literals cannot confuse
    structural scanners.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    bc_depth = 0
    while i < n:
        if bc_depth > 0:
            if text[i : i + 2] == "/*":
                bc_depth += 1
                i += 2
            elif text[i : i + 2] == "*/":
                bc_depth -= 1
                out.append(" ")
                i += 2
            else:
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue

        if text[i : i + 2] == "//":
            nl = text.find("\n", i + 2)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue

        if text[i : i + 2] == "/*":
            bc_depth = 1
            i += 2
            continue

        # Raw string literal: r"...", r#"..."#, br"...", br#"..."#
        if text[i] in ("r", "b") and (
            i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            rm = re.match(r'b?r(#*)"', text[i:])
            if rm:
                hashes = rm.group(1)
                start = i
                i += rm.end()
                end_delim = '"' + hashes
                end = text.find(end_delim, i)
                if end == -1:
                    chunk = text[start:]
                    i = n
                else:
                    chunk = text[start : end + len(end_delim)]
                    i = end + len(end_delim)
                if blank_strings:
                    out.append("\n" * chunk.count("\n") or " ")
                else:
                    out.append(chunk)
                continue

        # Standard string literal
        if text[i] == '"':
            start = i
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            chunk = text[start:i]
            if blank_strings:
                out.append("\n" * chunk.count("\n") or " ")
            else:
                out.append(chunk)
            continue

        # Char literal (distinguished from lifetimes like `'a` / `'de`)
        if text[i] == "'" and i + 1 < n:
            if text[i + 1] == "\\":
                end = text.find("'", i + 2)
                if end != -1 and "\n" not in text[i : end + 1]:
                    chunk = text[i : end + 1]
                    out.append(" " if blank_strings else chunk)
                    i = end + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
                chunk = text[i : i + 3]
                out.append(" " if blank_strings else chunk)
                i += 3
                continue

        out.append(text[i])
        i += 1
    return "".join(out)


def _production_rust_text(rs_file: Path, blank_strings: bool = False) -> str:
    text = rs_file.read_text(encoding="utf-8")
    test_lines = umutate._test_line_ranges(text)
    prod = "\n".join(
        line if idx not in test_lines else ""
        for idx, line in enumerate(text.splitlines(), 1)
    )
    return _strip_rust_comments(prod, blank_strings=blank_strings)


# ---------------------------------------------------------------------------
# 4. Comby rule hygiene
# ---------------------------------------------------------------------------


def _collect_production_constants(root: Path = ROOT) -> set[str]:
    """Collect SCREAMING_SNAKE constants across production `salt/src/**/*.rs`."""
    src_dir = root / "salt" / "src"
    if not src_dir.is_dir():
        return set()
    names: set[str] = set()
    const_re = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?const\s+([A-Z][A-Z0-9_]+)\s*:")
    for rs_file in sorted(src_dir.rglob("*.rs")):
        if _is_test_source(rs_file, src_dir):
            continue
        prod = _production_rust_text(rs_file, blank_strings=True)
        names.update(const_re.findall(prod))
    return names


def collect_prefix_constants(root: Path = ROOT) -> dict[str, list[str]]:
    """Return production constants in `salt/src` that are strict prefixes of another."""
    names = _collect_production_constants(root)
    prefixes: dict[str, list[str]] = {}
    for a in sorted(names):
        longer = sorted(b for b in names if b != a and b.startswith(a))
        if longer:
            prefixes[a] = longer
    return prefixes


def collect_suffix_constants(root: Path = ROOT) -> dict[str, list[str]]:
    """Return production constants in `salt/src` that are strict suffixes of another."""
    names = _collect_production_constants(root)
    suffixes: dict[str, list[str]] = {}
    for a in sorted(names):
        longer = sorted(b for b in names if b != a and b.endswith(a))
        if longer:
            suffixes[a] = longer
    return suffixes


# Matches comby holes: `:[[id]]`, `:[x]`, `:[x:e]`, `:[x~regex]` (with `[...]` classes),
# `:[x\n]`, `:[x.]`, and RHS attribute accessors `:[x.ATTR]`.
_COMBY_HOLE_RE = re.compile(
    r":\[\[([A-Za-z_][A-Za-z0-9_]*)\]\]"
    r"|:\[([A-Za-z_][A-Za-z0-9_]*)"
    r"(?:(?:~(?:[^\[\]]|\[[^\]]*\])*)|(?::[A-Za-z_][A-Za-z0-9_]*)|(?:\.[A-Za-z_][A-Za-z0-9_]*)|\\n|\.)?\]"
)

_NON_IDENT_BOUNDARY_RE = re.compile(
    r"~(?:\[\^(?:A-Za-z0-9_|a-zA-Z0-9_|0-9A-Za-z_|0-9a-zA-Z_|\\w)\]|\\W|\[\\W\])"
)


def _extract_comby_holes(template: str) -> set[str]:
    return {m.group(1) or m.group(2) for m in _COMBY_HOLE_RE.finditer(template)}


def _is_boundary_anchored_hole(hole_text: str) -> bool:
    return bool(_NON_IDENT_BOUNDARY_RE.search(hole_text))


def lint_comby_rules_source(
    text: str,
    prefix_constants: dict[str, list[str]],
    label: str,
    suffix_constants: dict[str, list[str]] | None = None,
) -> list[str]:
    errors: list[str] = []
    suffix_constants = suffix_constants or {}

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "==>" not in line:
            errors.append(f"{label}:{lineno}: missing `==>` separator in comby rule")
            continue
        pattern, replacement = line.split("==>", 1)
        pattern = pattern.rstrip()
        replacement = replacement.strip()
        if not pattern:
            errors.append(f"{label}:{lineno}: empty pattern before `==>`")
            continue

        # Every hole referenced in REPLACEMENT must be bound in PATTERN (catches typos
        # like binding `:[[recv]]` on LHS and writing `:[[rcv]]` on RHS).
        lhs_holes = _extract_comby_holes(pattern)
        rhs_holes = _extract_comby_holes(replacement)
        unbound = sorted(rhs_holes - lhs_holes)
        if unbound:
            errors.append(
                f"{label}:{lineno}: replacement references unbound comby hole(s): "
                f"{', '.join(unbound)}"
            )

        for const, longer in prefix_constants.items():
            for match in re.finditer(
                rf"(?<![A-Za-z0-9_]){re.escape(const)}(?![A-Za-z0-9_])", pattern
            ):
                rest = pattern[match.end() :]
                # Comby literals are not word-anchored: a prefix constant at the end of a
                # pattern or immediately followed by an unconstrained hole can match inside
                # a longer constant name unless anchored with a negated identifier class.
                if rest == "":
                    errors.append(
                        f"{label}:{lineno}: bare prefix constant `{const}` is not boundary-anchored "
                        f"(can match inside {', '.join(longer)}); append `:[b~[^A-Za-z0-9_]]`"
                    )
                elif rest.startswith(":["):
                    hm = _COMBY_HOLE_RE.match(rest)
                    if not hm or not _is_boundary_anchored_hole(hm.group(0)):
                        errors.append(
                            f"{label}:{lineno}: bare prefix constant `{const}` is not "
                            f"boundary-anchored (can match inside {', '.join(longer)}); "
                            "append `:[b~[^A-Za-z0-9_]]`"
                        )

        for const, longer in suffix_constants.items():
            for match in re.finditer(
                rf"(?<![A-Za-z0-9_]){re.escape(const)}(?![A-Za-z0-9_])", pattern
            ):
                before = pattern[: match.start()]
                if before == "":
                    errors.append(
                        f"{label}:{lineno}: bare suffix constant `{const}` is not left-anchored "
                        f"(can match inside {', '.join(longer)}); prepend `:[b~[^A-Za-z0-9_]]`"
                    )
                elif before.endswith("]"):
                    holes = list(_COMBY_HOLE_RE.finditer(before))
                    if holes and holes[-1].end() == len(before):
                        if not _is_boundary_anchored_hole(holes[-1].group(0)):
                            errors.append(
                                f"{label}:{lineno}: bare suffix constant `{const}` is not "
                                f"left-anchored (can match inside {', '.join(longer)}); "
                                "prepend `:[b~[^A-Za-z0-9_]]`"
                            )
    return errors


def check_comby_rules(root: Path = ROOT, require_comby: bool = False) -> list[str]:
    errors: list[str] = []
    ops_dir = root / "mutants" / "operators"
    if not ops_dir.is_dir():
        return errors
    prefix_constants = collect_prefix_constants(root)
    suffix_constants = collect_suffix_constants(root)
    comby_bin = shutil.which("comby")
    if require_comby and comby_bin is None:
        errors.append("`comby` binary not found on PATH (--require-comby)")

    for rules_file in sorted(ops_dir.glob("*/*.rules")):
        rel = str(rules_file.relative_to(root))
        rules_text = rules_file.read_text(encoding="utf-8")
        errors.extend(
            lint_comby_rules_source(rules_text, prefix_constants, rel, suffix_constants)
        )

        # When `comby` is installed, verify each pack matches >= 1 production site and
        # introduces no unexpanded `:[` hole tokens in rewritten output.
        manifest_path = rules_file.parent / "manifest.toml"
        if comby_bin and manifest_path.is_file():
            try:
                pack = umutate.validate_pack_manifest(
                    manifest_path, tomllib.loads(manifest_path.read_text(encoding="utf-8"))
                )
            except (ValueError, tomllib.TOMLDecodeError):
                continue
            targets = umutate.resolve_targets(pack, None, root=root)
            rules: list[tuple[int, str, str]] = []
            for lineno, raw in enumerate(rules_text.splitlines(), 1):
                ln = raw.strip()
                if ln and not ln.startswith("#") and "==>" in ln:
                    pat, rep = ln.split("==>", 1)
                    rules.append((lineno, pat.strip(), rep.strip()))
            pack_hits = 0
            for target in targets:
                src_path = root / target
                if not src_path.is_file():
                    continue
                text = src_path.read_text(encoding="utf-8")
                test_lines = umutate._test_line_ranges(text)
                prod = "\n".join(
                    ln if idx not in test_lines else ""
                    for idx, ln in enumerate(text.splitlines(), 1)
                )
                orig_hole_count = prod.count(":[")
                for lineno, pat, rep in rules:
                    res = subprocess.run(
                        [comby_bin, pat, rep, "-stdin", "-matcher", ".rs", "-json-lines"],
                        input=prod,
                        text=True,
                        capture_output=True,
                    )
                    non_warning_stderr = [
                        ln
                        for ln in res.stderr.splitlines()
                        if ln.strip() and not ln.startswith("WARNING:")
                    ]
                    if res.returncode != 0 or non_warning_stderr:
                        detail = res.stderr.strip() or f"exit code {res.returncode}"
                        errors.append(
                            f"{rel}:{lineno}: comby failed on {target}: {detail}"
                        )
                        continue
                    if not res.stdout.strip():
                        continue
                    for jline in res.stdout.strip().splitlines():
                        try:
                            payload = json.loads(jline)
                        except json.JSONDecodeError as err:
                            errors.append(
                                f"{rel}:{lineno}: invalid comby JSON on {target}: {err}"
                            )
                            continue
                        subs = payload.get("in_place_substitutions", [])
                        pack_hits += len(subs)
                        rewritten = payload.get("rewritten_source", "")
                        unexpanded = rewritten.count(":[") > orig_hole_count
                        if not unexpanded:
                            for sub in subs:
                                rep_content = sub.get("replacement_content", "")
                                env_vals = [
                                    env.get("value", "")
                                    for env in sub.get("environment", [])
                                ]
                                for hm in _COMBY_HOLE_RE.finditer(rep_content):
                                    if not any(hm.group(0) in v for v in env_vals):
                                        unexpanded = True
                                        break
                                if unexpanded:
                                    break
                        if unexpanded:
                            errors.append(
                                f"{rel}:{lineno}: comby rewrite on {target} left "
                                "unexpanded `:[` hole"
                            )
            if rules and targets and pack_hits == 0:
                errors.append(
                    f"{rel}: pack `{pack['name']}` matched 0 production sites across {targets}"
                )
    return errors


# ---------------------------------------------------------------------------
# 5. Hand-rolled serde / Compact codec discovery & test-body verification
# ---------------------------------------------------------------------------

_SERDE_TRAIT_PATHS = frozenset(
    {
        "Serialize",
        "serde::Serialize",
        "serde::ser::Serialize",
        "Deserialize",
        "serde::Deserialize",
        "serde::de::Deserialize",
    }
)
_COMPACT_TRAIT_PATHS = frozenset({"Compact", "reth_codecs::Compact"})
_SERDE_WITH_RE = re.compile(r'(?:serialize_with|deserialize_with|with)\s*=\s*"([^"]+)"')
_SERDE_MOD_RE = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?mod\s+([a-z0-9_]+_serde)\b")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SERDE_CALL_RE = re.compile(
    r"\b(?:decode_from_slice|encode_to_vec|from_str|from_slice|from_reader|"
    r"to_string|to_vec|deserialize|serialize)\b"
)


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos].isspace():
        pos += 1
    return pos


def _skip_balanced_angles(text: str, pos: int) -> int:
    """Advance past a balanced `<...>` generic parameter/argument list."""
    n = len(text)
    if pos >= n or text[pos] != "<":
        return pos
    depth = 1
    pos += 1
    while pos < n and depth > 0:
        if text[pos : pos + 2] == "->":
            pos += 2
            continue
        if text[pos] == "<":
            depth += 1
        elif text[pos] == ">":
            depth -= 1
        pos += 1
    return pos


def _read_rust_path(text: str, pos: int) -> tuple[str | None, int]:
    """Read a Rust path like `::serde::de::Deserialize`, returning `(path, new_pos)`."""
    n = len(text)
    pos = _skip_ws(text, pos)
    segments: list[str] = []
    if text[pos : pos + 2] == "::":
        pos += 2
        pos = _skip_ws(text, pos)
    m = _IDENT_RE.match(text, pos)
    if not m:
        return None, pos
    segments.append(m.group(0))
    pos = m.end()
    while True:
        save = pos
        pos = _skip_ws(text, pos)
        if text[pos : pos + 2] != "::":
            pos = save
            break
        pos = _skip_ws(text, pos + 2)
        m = _IDENT_RE.match(text, pos)
        if not m:
            pos = save
            break
        segments.append(m.group(0))
        pos = m.end()
    return "::".join(segments), pos


def _normalize_serde_with_target(target: str) -> str | None:
    """Normalize a `#[serde(*with = "...")]` target to its local codec/module name."""
    parts = [p.strip() for p in target.strip().lstrip(":").split("::") if p.strip()]
    while parts and parts[0] in {"crate", "self", "super"}:
        parts.pop(0)
    if not parts or parts[0] == "serde_arrays":
        return None
    if len(parts) >= 2 and parts[-1] in {"serialize", "deserialize"}:
        return parts[-2]
    return parts[-1]


def _extract_impl_codecs(code_no_strings: str) -> set[str]:
    """Parse manual Serialize/Deserialize/Compact impl headers (multi-line & nested generics)."""
    found: set[str] = set()
    for m in re.finditer(r"\bimpl\b", code_no_strings):
        pos = _skip_ws(code_no_strings, m.end())
        if pos < len(code_no_strings) and code_no_strings[pos] == "<":
            pos = _skip_balanced_angles(code_no_strings, pos)
            pos = _skip_ws(code_no_strings, pos)

        trait_path, pos = _read_rust_path(code_no_strings, pos)
        if not trait_path:
            continue
        pos = _skip_ws(code_no_strings, pos)
        if pos < len(code_no_strings) and code_no_strings[pos] == "<":
            pos = _skip_balanced_angles(code_no_strings, pos)
        pos = _skip_ws(code_no_strings, pos)

        for_m = re.match(r"for\b", code_no_strings[pos:])
        if not for_m:
            continue
        pos = _skip_ws(code_no_strings, pos + for_m.end())

        # Skip leading references/lifetimes if any (unlikely on hand-rolled codecs, safe to guard)
        if pos < len(code_no_strings) and code_no_strings[pos] == "$":
            continue  # macro metavariable (e.g. `impl Compress for $name`)
        target_path, _ = _read_rust_path(code_no_strings, pos)
        if not target_path:
            continue
        target_name = target_path.split("::")[-1]

        if trait_path in _SERDE_TRAIT_PATHS:
            found.add(target_name)
        elif trait_path in _COMPACT_TRAIT_PATHS:
            found.add(f"Compact:{target_name}")
    return found


def _extract_serde_with_owners(prod_text: str) -> dict[str, set[str]]:
    """Map normalized `#[serde(*with = "...")]` codec names to enclosing struct/enum names."""
    owners: dict[str, set[str]] = {}
    n = len(prod_text)
    for m in re.finditer(r"\b(?:struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\b", prod_text):
        type_name = m.group(1)
        pos = _skip_ws(prod_text, m.end())
        if pos < n and prod_text[pos] == "<":
            pos = _skip_balanced_angles(prod_text, pos)
            pos = _skip_ws(prod_text, pos)
        # Skip optional `where ...` clause up to `{`, `(`, or `;`.
        while pos < n and prod_text[pos] not in "{(;":
            pos += 1
        if pos >= n or prod_text[pos] == ";":
            continue
        open_ch = prod_text[pos]
        close_ch = "}" if open_ch == "{" else ")"
        depth = 1
        body_start = pos + 1
        pos += 1
        while pos < n and depth > 0:
            if prod_text[pos] == '"':
                pos += 1
                while pos < n:
                    if prod_text[pos] == "\\":
                        pos += 2
                        continue
                    if prod_text[pos] == '"':
                        pos += 1
                        break
                    pos += 1
                continue
            if prod_text[pos] == open_ch:
                depth += 1
            elif prod_text[pos] == close_ch:
                depth -= 1
            pos += 1
        body = prod_text[body_start : pos - 1]
        for attr in re.finditer(r"#\[serde\((.*?)\)\]", body, re.DOTALL):
            for wm in _SERDE_WITH_RE.finditer(attr.group(1)):
                norm = _normalize_serde_with_target(wm.group(1))
                if norm:
                    owners.setdefault(norm, set()).add(type_name)
    return owners


def _discover_codecs_and_owners(src_dir: Path) -> tuple[set[str], dict[str, set[str]]]:
    codecs: set[str] = set()
    serde_with_owners: dict[str, set[str]] = {}
    for rs_file in sorted(src_dir.rglob("*.rs")):
        if _is_test_source(rs_file, src_dir):
            continue
        prod_with_strings = _production_rust_text(rs_file, blank_strings=False)
        prod_no_strings = _production_rust_text(rs_file, blank_strings=True)

        codecs.update(_extract_impl_codecs(prod_no_strings))
        for m in _SERDE_MOD_RE.finditer(prod_no_strings):
            codecs.add(m.group(1))

        # Capture multi-line #[serde(...)] attributes in production code (comments stripped).
        for attr in re.finditer(r"#\[serde\((.*?)\)\]", prod_with_strings, re.DOTALL):
            for m in _SERDE_WITH_RE.finditer(attr.group(1)):
                norm = _normalize_serde_with_target(m.group(1))
                if norm:
                    codecs.add(norm)

        for codec_name, owners in _extract_serde_with_owners(prod_with_strings).items():
            serde_with_owners.setdefault(codec_name, set()).update(owners)

    return codecs, serde_with_owners


def discover_hand_rolled_codecs(src_dir: Path) -> set[str]:
    """Discover all hand-rolled Serialize/Deserialize/Compact codecs in production salt/src."""
    codecs, _ = _discover_codecs_and_owners(src_dir)
    return codecs


def parse_exercised_codecs(test_file: Path) -> set[str]:
    text = test_file.read_text(encoding="utf-8")
    m = re.search(
        r"const\s+EXERCISED_CODECS\s*:\s*&\[&str\]\s*=\s*&\[(.*?)\];", text, re.DOTALL
    )
    if not m:
        raise ValueError(f"{test_file}: missing `const EXERCISED_CODECS: &[&str]` registry")
    return set(re.findall(r'"([^"]+)"', m.group(1)))


def _extract_test_fn_bodies(test_text: str) -> list[tuple[str, str]]:
    """Return `(fn_name, body_without_comments_or_strings)` for each `#[test]` fn."""
    clean = _strip_rust_comments(test_text, blank_strings=True)
    results: list[tuple[str, str]] = []
    n = len(clean)
    for m in re.finditer(r"#\[\s*(?:core::prelude::v1::)?test\s*\]", clean):
        pos = m.end()
        # Skip intervening attributes like `#[cfg(...)]` or `#[ignore]`
        while True:
            pos = _skip_ws(clean, pos)
            if clean[pos : pos + 2] == "#[":
                depth = 1
                pos += 2
                while pos < n and depth > 0:
                    if clean[pos] == "[":
                        depth += 1
                    elif clean[pos] == "]":
                        depth -= 1
                    pos += 1
            else:
                break
        fn_m = re.match(
            r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b",
            clean[pos:],
        )
        if not fn_m:
            continue
        fn_name = fn_m.group(1)
        brace = clean.find("{", pos + fn_m.end())
        if brace == -1:
            continue
        depth = 1
        k = brace + 1
        while k < n and depth > 0:
            if clean[k] == "{":
                depth += 1
            elif clean[k] == "}":
                depth -= 1
            k += 1
        if depth == 0:
            results.append((fn_name, clean[brace + 1 : k - 1]))
    return results


def _codec_exercised_in_tests(
    codec: str,
    test_bodies: list[tuple[str, str]],
    local_wrappers: dict[str, set[str]],
    src_owners: dict[str, set[str]],
) -> bool:
    """Return True if `codec` is referenced inside an actual `#[test]` function body."""
    if codec.startswith("Compact:"):
        ty = codec.split(":", 1)[1]
        ty_re = re.compile(rf"\b{re.escape(ty)}\b")
        compact_re = re.compile(r"\b(?:Compact|to_compact|from_compact)\b")
        return any(ty_re.search(body) and compact_re.search(body) for _, body in test_bodies)

    direct_idents = {codec} | local_wrappers.get(codec, set())
    for ident in direct_idents:
        ident_re = re.compile(rf"\b{re.escape(ident)}\b")
        if any(ident_re.search(body) for _, body in test_bodies):
            return True

    # For private `#[serde(*with = "...")]` helpers attached to a struct/enum in
    # `salt/src` (such as `deserialize_checked_data` on `SaltValue`), verify the
    # owning type is actually serialized/deserialized inside a `#[test]` body.
    for owner in src_owners.get(codec, set()):
        owner_re = re.compile(rf"\b{re.escape(owner)}\b")
        if any(
            owner_re.search(body) and _SERDE_CALL_RE.search(body) for _, body in test_bodies
        ):
            return True

    return False


def check_serde_registry(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    src_dir = root / "salt" / "src"
    test_file = root / "salt" / "tests" / "serde_roundtrip.rs"
    if not test_file.is_file():
        return ["salt/tests/serde_roundtrip.rs is missing"]

    discovered, src_owners = _discover_codecs_and_owners(src_dir)
    try:
        registered = parse_exercised_codecs(test_file)
    except ValueError as err:
        return [str(err)]

    missing = sorted(discovered - registered)
    stale = sorted(registered - discovered)
    if missing:
        errors.append(
            "hand-rolled serde/codec(s) missing from salt/tests/serde_roundtrip.rs "
            f"EXERCISED_CODECS: {', '.join(missing)}"
        )
    if stale:
        errors.append(
            "stale entries in salt/tests/serde_roundtrip.rs EXERCISED_CODECS: "
            f"{', '.join(stale)}"
        )

    test_text = test_file.read_text(encoding="utf-8")
    test_bodies = _extract_test_fn_bodies(test_text)
    local_wrappers = _extract_serde_with_owners(
        _strip_rust_comments(test_text, blank_strings=False)
    )
    unexercised = sorted(
        codec
        for codec in registered
        if not _codec_exercised_in_tests(codec, test_bodies, local_wrappers, src_owners)
    )
    if unexercised:
        errors.append(
            "EXERCISED_CODECS entry/entries not referenced inside any `#[test]` body in "
            f"salt/tests/serde_roundtrip.rs: {', '.join(unexercised)}"
        )

    return errors


# ---------------------------------------------------------------------------
# 6. Stale local doc references & rustdoc markdown doctest check
# ---------------------------------------------------------------------------

_LOCAL_MD_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])("
    r"(?:\.{1,2}/)*(?:[A-Za-z0-9_-]+/)*(?:README|Readme|readme|REVIEW|AGENTS|CLAUDE|NOTICE|CHANGELOG)\.md"
    r"|(?:\.{1,2}/)*(?:banderwagon|ipa-multipoint|mutants|salt|docs)/[A-Za-z0-9_./-]+\.md"
    r")\b"
)

_EXTERNAL_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(https?://[^)]+\)")


def _resolve_local_doc_ref(root: Path, source_path: Path, ref: str) -> bool:
    """Resolve a local `.md` reference against `source_path.parent` first, then `root`."""
    root_resolved = root.resolve()
    candidates = [(source_path.parent / ref).resolve()]
    if not ref.startswith(("./", "../")):
        candidates.append((root / ref).resolve())
    for candidate in candidates:
        try:
            candidate.relative_to(root_resolved)
        except ValueError:
            continue
        if candidate.is_file():
            return True
    return False


def check_stale_doc_references(root: Path = ROOT) -> list[str]:
    """Fail when config/workflow/script/source/doc files point to missing local `.md` docs."""
    errors: list[str] = []
    scan_paths: list[Path] = []
    for glob_pat in (
        ".cargo/*.toml",
        "Cargo.toml",
        "*/Cargo.toml",
        "mutants/**/*.toml",
        "mutants/**/*.rules",
        "scripts/*.sh",
        "scripts/*.py",
        ".github/workflows/*.yml",
        ".github/scripts/*.py",
        "salt/src/**/*.rs",
        "README.md",
        "salt/README.md",
        "banderwagon/readme.md",
        "ipa-multipoint/Readme.md",
        "mutants/README.md",
        "mutants/operators/README.md",
        "NOTICE.md",
        "REVIEW.md",
    ):
        scan_paths.extend(sorted(root.glob(glob_pat)))

    seen: set[Path] = set()
    for path in scan_paths:
        if (
            not path.is_file()
            or path in seen
            or path.name in {"repo_lint.py", "test_repo_tooling.py"}
        ):
            continue
        seen.add(path)
        rel = str(path.relative_to(root))
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            # Strip full external markdown links `[label](https://...)` first so link
            # labels mentioning upstream doc filenames do not false-positive, then strip
            # bare URLs.
            scrubbed = _EXTERNAL_MD_LINK_RE.sub("", line)
            scrubbed = re.sub(r"https?://\S+", "", scrubbed)
            for m in _LOCAL_MD_REF_RE.finditer(scrubbed):
                ref = m.group(1)
                if not _resolve_local_doc_ref(root, path, ref):
                    errors.append(
                        f"{rel}:{lineno}: stale local doc reference `{ref}` (file does not exist)"
                    )
    return errors


def _list_tracked_files(root: Path, suffix: str) -> list[Path]:
    """List git-tracked files ending in `suffix`, falling back to `rglob` for non-git dirs."""
    root_resolved = root.resolve()
    top = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
        text=True,
        capture_output=True,
    )
    if top.returncode == 0 and Path(top.stdout.strip()).resolve() == root_resolved:
        ls = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "--", f"*{suffix}"],
            capture_output=True,
        )
        if ls.returncode == 0:
            paths = []
            for raw in ls.stdout.split(b"\0"):
                if not raw:
                    continue
                p = root / raw.decode("utf-8")
                if p.is_file():
                    paths.append(p)
            return sorted(paths)

    results: list[Path] = []
    for p in sorted(root.rglob(f"*{suffix}")):
        rel_parts = p.relative_to(root).parts
        if any(part in {".git", "target"} for part in rel_parts):
            continue
        if p.is_file():
            results.append(p)
    return results


_DOC_INCLUDE_STR_RE = re.compile(
    r"#!?\[\s*doc\s*=\s*include_str!\s*\(\s*\"([^\"]+\.md)\"\s*\)\s*\]"
)
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")


def discover_rustdoc_markdown_files(root: Path = ROOT) -> list[Path]:
    """Return tracked `.md` files included into rustdoc via `#[doc = include_str!(...)]`."""
    root_resolved = root.resolve()
    tracked_mds = {p.resolve() for p in _list_tracked_files(root, ".md")}
    included: set[Path] = set()
    for rs_file in _list_tracked_files(root, ".rs"):
        text = _strip_rust_comments(rs_file.read_text(encoding="utf-8"), blank_strings=False)
        for m in _DOC_INCLUDE_STR_RE.finditer(text):
            target = (rs_file.parent / m.group(1)).resolve()
            try:
                target.relative_to(root_resolved)
            except ValueError:
                continue
            if target in tracked_mds and target.is_file():
                included.add(target)
    return sorted(included)


def _is_rustdoc_ignore_fence(info: str) -> bool:
    tokens = [t.strip().lower() for t in re.split(r"[\s,]+", info) if t.strip()]
    return any(tok == "ignore" or tok.startswith("ignore-") for tok in tokens)


def check_markdown_doctests(root: Path = ROOT) -> list[str]:
    """Reject uncompiled `ignore` code fences inside rustdoc-included tracked markdown."""
    errors: list[str] = []
    root_resolved = root.resolve()
    for md in discover_rustdoc_markdown_files(root):
        rel = str(md.relative_to(root_resolved))
        active_fence: tuple[str, int] | None = None
        for lineno, line in enumerate(md.read_text(encoding="utf-8").splitlines(), 1):
            if active_fence is not None:
                fch, flen = active_fence
                if re.match(rf"^\s*{re.escape(fch)}{{{flen},}}\s*$", line):
                    active_fence = None
                continue
            m = _FENCE_OPEN_RE.match(line)
            if not m:
                continue
            fence, info = m.group(1), m.group(2)
            # CommonMark: backtick info strings cannot contain backticks (inline code).
            if fence[0] == "`" and "`" in info:
                continue
            active_fence = (fence[0], len(fence))
            if _is_rustdoc_ignore_fence(info):
                errors.append(
                    f"{rel}:{lineno}: uncompiled rustdoc `{info.strip()}` fence in "
                    "rustdoc-included markdown"
                )
    return errors


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def run_all_checks(
    root: Path = ROOT,
    check_md_doctests: bool = False,
    require_comby: bool = False,
) -> list[str]:
    errors: list[str] = []
    errors.extend(check_bash32(root))
    errors.extend(check_configs(root))
    errors.extend(check_comby_rules(root, require_comby=require_comby))
    errors.extend(check_serde_registry(root))
    errors.extend(check_stale_doc_references(root))
    if check_md_doctests:
        errors.extend(check_markdown_doctests(root))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--require-comby",
        action="store_true",
        help="fail closed if the `comby` binary is not found on PATH",
    )
    parser.add_argument(
        "--check-markdown-doctests",
        action="store_true",
        help="reject uncompiled ignore fences in rustdoc-included tracked markdown files",
    )
    args = parser.parse_args()

    errors = run_all_checks(
        ROOT,
        check_md_doctests=args.check_markdown_doctests,
        require_comby=args.require_comby,
    )
    if errors:
        print(f"repo_lint: FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("repo_lint: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
