#!/usr/bin/env python3
"""Unit and smoke tests for SALT's mutation gate, custom-operator driver, and repo linter."""
from __future__ import annotations

import argparse
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import mutation_gate  # noqa: E402
import repo_lint  # noqa: E402
import umutate  # noqa: E402


class MutationGateTests(unittest.TestCase):
    def test_load_real_suppressions_schema_valid(self) -> None:
        fn_sups, line_sups = mutation_gate.load_suppressions(
            ROOT / "mutants" / "suppressions.toml"
        )
        self.assertIsInstance(fn_sups, list)
        self.assertIsInstance(line_sups, list)
        self.assertGreater(len(fn_sups) + len(line_sups), 0)
        for sup in fn_sups:
            self.assertEqual(sup.kind, "function")
            self.assertIn(sup.category, mutation_gate.VALID_CATEGORIES)
            self.assertTrue(sup.pattern)
        for sup in line_sups:
            self.assertEqual(sup.kind, "line")
            self.assertIn(sup.category, mutation_gate.VALID_CATEGORIES)
            self.assertTrue(sup.mutant)

    def test_rejects_unknown_top_level_and_entry_keys_without_double_reporting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sup.toml"
            p.write_text("extra_dead_key = true\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown top-level key"):
                mutation_gate.load_suppressions(p)

            p.write_text(
                """
[[suppress]]
kind = "line"
category = "equivalent"
file = "salt/src/types.rs"
mutant = "replace + with -"
justification = "proof"
reviewer = "r"
dead_config_knob = 42
""",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "dead_config_knob"):
                mutation_gate.load_suppressions(p)

            # `pattern` is invalid on kind = "line"
            p.write_text(
                """
[[suppress]]
kind = "line"
category = "equivalent"
file = "salt/src/types.rs"
mutant = "replace + with -"
pattern = "should_not_be_here"
justification = "proof"
reviewer = "r"
""",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "pattern"):
                mutation_gate.load_suppressions(p)

            # `line` on kind = "function" must be reported ONCE (no double-report).
            p.write_text(
                """
[[suppress]]
kind = "function"
category = "equivalent"
file = "salt/src/types.rs"
pattern = "foo"
line = 10
justification = "proof"
reviewer = "r"
""",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                mutation_gate.load_suppressions(p)
            err_lines = [ln for ln in str(ctx.exception).splitlines() if ln.startswith("- ")]
            self.assertEqual(len(err_lines), 1, err_lines)
            self.assertIn("line", err_lines[0])

            # Invalid `kind` must use an empty kind-specific allowed-key set so
            # `pattern` / `line` fail closed rather than silently passing via union.
            p.write_text(
                """
[[suppress]]
kind = "bogus"
category = "equivalent"
file = "salt/src/types.rs"
pattern = "foo"
line = 10
justification = "proof"
reviewer = "r"
""",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                mutation_gate.load_suppressions(p)
            msg = str(ctx.exception)
            self.assertIn("kind must be one of", msg)
            self.assertIn("unknown or dead key(s): line, pattern", msg)
            err_lines = [ln for ln in msg.splitlines() if ln.startswith("- ")]
            self.assertEqual(len(err_lines), 2, err_lines)

    def test_fail_closed_on_missing_results_dir_or_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist"
            args = argparse.Namespace(
                results=str(missing), suppressions=None, comment=None, summary=None
            )
            with redirect_stderr(io.StringIO()):
                self.assertEqual(mutation_gate.cmd_report(args), 2)

            incomplete = Path(tmp) / "incomplete"
            incomplete.mkdir()
            (incomplete / "caught.txt").write_text("", encoding="utf-8")
            args.results = str(incomplete)
            with redirect_stderr(io.StringIO()):
                self.assertEqual(mutation_gate.cmd_report(args), 2)

    def test_asymmetric_category_matching_and_line_pinning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sup = t / "suppressions.toml"
            sup.write_text(
                """
[[suppress]]
kind = "line"
category = "timeout"
file = "salt/src/a.rs"
mutant = "replace < with <= in foo"
justification = "hangs"
reviewer = "r"

[[suppress]]
kind = "line"
category = "equivalent"
file = "salt/src/b.rs"
line = 10
mutant = "replace + with * in bar"
justification = "equivalent at line 10 only"
reviewer = "r"
""",
                encoding="utf-8",
            )

            # A timeout suppression MUST cover timeout.txt...
            res_ok = t / "res_ok"
            res_ok.mkdir()
            (res_ok / "caught.txt").write_text("salt/src/x.rs:1:1: caught\n", encoding="utf-8")
            (res_ok / "missed.txt").write_text(
                "salt/src/b.rs:10:5: replace + with * in bar\n", encoding="utf-8"
            )
            (res_ok / "timeout.txt").write_text(
                "salt/src/a.rs:99:1: replace < with <= in foo\n"
                "salt/src/b.rs:10:5: replace + with * in bar\n",
                encoding="utf-8",
            )
            args = argparse.Namespace(
                results=str(res_ok), suppressions=str(sup), comment=None, summary=None
            )
            with redirect_stdout(io.StringIO()):
                self.assertEqual(mutation_gate.cmd_report(args), 0)

            # ...but NEVER excuse a survivor in missed.txt!
            res_bad_timeout = t / "res_bad_timeout"
            res_bad_timeout.mkdir()
            (res_bad_timeout / "caught.txt").write_text("", encoding="utf-8")
            (res_bad_timeout / "missed.txt").write_text(
                "salt/src/a.rs:99:1: replace < with <= in foo\n", encoding="utf-8"
            )
            args.results = str(res_bad_timeout)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(mutation_gate.cmd_report(args), 1)

            # Pinned line=10 MUST NOT suppress identical mutant at line 20.
            res_wrong_line = t / "res_wrong_line"
            res_wrong_line.mkdir()
            (res_wrong_line / "caught.txt").write_text("", encoding="utf-8")
            (res_wrong_line / "missed.txt").write_text(
                "salt/src/b.rs:20:5: replace + with * in bar\n", encoding="utf-8"
            )
            args.results = str(res_wrong_line)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(mutation_gate.cmd_report(args), 1)

    def test_orphans_detects_stale_and_pinned_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sup = t / "suppressions.toml"
            sup.write_text(
                """
[[suppress]]
kind = "line"
category = "equivalent"
file = "salt/src/b.rs"
line = 10
mutant = "replace + with * in bar"
justification = "equiv"
reviewer = "r"
""",
                encoding="utf-8",
            )
            uni = t / "universe.txt"
            uni.write_text(
                "\x1b[32msalt/src/b.rs:10:5: replace + with * in bar\x1b[0m\n",
                encoding="utf-8",
            )
            args = argparse.Namespace(suppressions=str(sup), universe=str(uni))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(mutation_gate.cmd_orphans(args), 0)

            # Line drifted from 10 to 11 -> orphan check must fail!
            uni.write_text("salt/src/b.rs:11:5: replace + with * in bar\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(mutation_gate.cmd_orphans(args), 1)


class UmutateTests(unittest.TestCase):
    def test_load_real_packs(self) -> None:
        packs = umutate.load_packs(None)
        names = {p["name"] for p in packs}
        self.assertTrue({"canon", "endian", "trie"}.issubset(names))
        for p in packs:
            self.assertTrue(p["description"])
            self.assertGreater(len(umutate.resolve_targets(p, None)), 0)

    def test_manifest_strict_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_dir = Path(tmp) / "demo"
            pack_dir.mkdir()
            (pack_dir / "demo.rules").write_text("a ==> b\n", encoding="utf-8")

            # Unknown key rejected
            (pack_dir / "manifest.toml").write_text(
                """
name = "demo"
description = "Demo pack"
targets = ["salt/src/types.rs"]
rules = "demo.rules"
unused_knob = "ignored"
""",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "unknown key.*unused_knob"):
                umutate.load_packs(None, operators_dir=Path(tmp))

            # Padded name must be rejected (strict equality with directory name)
            (pack_dir / "manifest.toml").write_text(
                """
name = " demo "
description = "Demo pack"
targets = ["salt/src/types.rs"]
rules = "demo.rules"
""",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "must match pack directory"):
                umutate.load_packs(None, operators_dir=Path(tmp))

            # Invalid regex in `match` and missing `generator` rejected
            (pack_dir / "manifest.toml").write_text(
                """
name = "demo"
description = "Demo pack"
targets = ["salt/src/types.rs"]
rules = "demo.rules"
match = "[unclosed"
generator = "missing_gen.py"
""",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx:
                umutate.load_packs(None, operators_dir=Path(tmp))
            self.assertIn("invalid regex in `match`", str(ctx.exception))
            self.assertIn("`generator` file not found", str(ctx.exception))

    def test_main_catches_value_error_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_dir = Path(tmp) / "bad"
            pack_dir.mkdir()
            (pack_dir / "manifest.toml").write_text('name = "wrong"\n', encoding="utf-8")
            stderr = io.StringIO()
            with (
                mock.patch.object(umutate, "OPERATORS_DIR", Path(tmp)),
                mock.patch.object(umutate, "require_tools", lambda: None),
                mock.patch.object(sys, "argv", ["umutate.py", "plan"]),
                redirect_stderr(stderr),
            ):
                rc = umutate.main()
            self.assertEqual(rc, 2)
            self.assertIn("ERROR:", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

    def test_resolve_targets_uses_custom_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "a.rs").write_text("fn keep_me() {}\n", encoding="utf-8")
            (root / "src" / "b.rs").write_text("fn ignore_me() {}\n", encoding="utf-8")
            pack = {"targets": ["src/*.rs"], "match": "keep_me"}
            self.assertEqual(
                umutate.resolve_targets(pack, None, root=root),
                ["src/a.rs"],
            )

    def test_test_line_ranges_excludes_cfg_test_and_preserves_prod_after_out_of_line_mod(
        self,
    ) -> None:
        src = "\n".join(
            [
                "fn prod() {",  # 1
                "    let x = 1;",  # 2
                "}",  # 3
                "#[cfg(test)]",  # 4
                "mod test_utils;",  # 5
                "",  # 6
                "pub enum ProofError {",  # 7
                "    Failed,",  # 8
                "}",  # 9
                "#[cfg(test)]",  # 10
                '#[path = "state_tests/mod.rs"]',  # 11
                "mod state_tests;",  # 12
                "pub fn after_path_mod() {}",  # 13
                "#[cfg(test)]",  # 14
                "fn helper() -> [u8; 4] {",  # 15  (semicolon inside `[u8; 4]`)
                "    [0; 4]",  # 16
                "}",  # 17
                "pub fn after_array_ret() {}",  # 18
                "#[cfg(test)]",  # 19
                "mod tests {",  # 20
                "    #[test]",  # 21
                "    fn t() {",  # 22
                '        let s = "{";',  # 23
                "        assert_eq!(s.len(), 1);",  # 24
                "    }",  # 25
                "}",  # 26
            ]
        )
        test_lines = umutate._test_line_ranges(src)
        # Production lines must NOT be swallowed
        for prod_ln in (1, 2, 3, 7, 8, 9, 13, 18):
            self.assertNotIn(prod_ln, test_lines, f"prod line {prod_ln} wrongly marked as test")
        # Out-of-line mods, helper fn with `[u8; 4]`, and inline mod MUST be marked as test
        for test_ln in (4, 5, 10, 11, 12, 14, 15, 16, 17, 19, 20, 23, 26):
            self.assertIn(test_ln, test_lines, f"test line {test_ln} missing from test_lines")

        # Live check on salt/src/proof/mod.rs: `ProofError` must remain production code.
        proof_mod = (ROOT / "salt" / "src" / "proof" / "mod.rs").read_text(encoding="utf-8")
        proof_test_lines = umutate._test_line_ranges(proof_mod)
        for lineno, line in enumerate(proof_mod.splitlines(), 1):
            if "pub enum ProofError" in line:
                self.assertNotIn(lineno, proof_test_lines)
            if "mod test_utils;" in line:
                self.assertIn(lineno, proof_test_lines)


class RepoLintTests(unittest.TestCase):
    def test_bash32_lint_rejects_bash4_and_unguarded_arrays(self) -> None:
        bad_mapfile = "#!/usr/bin/env bash\nset -euo pipefail\nmapfile -t arr < <(echo a)\n"
        errs = repo_lint.lint_bash32_source(bad_mapfile, "bad.sh")
        self.assertTrue(any("mapfile" in e for e in errs), errs)

        bad_assoc = "#!/usr/bin/env bash\ndeclare -A map=()\n"
        errs = repo_lint.lint_bash32_source(bad_assoc, "bad.sh")
        self.assertTrue(any("-A" in e for e in errs), errs)

        bad_array = '#!/usr/bin/env bash\nset -euo pipefail\narr=()\ncmd "${arr[@]}"\n'
        errs = repo_lint.lint_bash32_source(bad_array, "bad.sh")
        self.assertTrue(any("unguarded array expansion" in e for e in errs), errs)

        good_array = (
            "#!/usr/bin/env bash\nset -euo pipefail\narr=()\n"
            'cmd ${arr[@]+"${arr[@]}"} "${#arr[@]}"\n'
        )
        self.assertEqual(repo_lint.lint_bash32_source(good_array, "good.sh"), [])

    def test_bash32_bitshift_does_not_trigger_heredoc_bypass(self) -> None:
        script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "x=$(( 1 << n ))\n"
            "(( y = 1 << m ))\n"
            "mapfile -t arr < <(echo a)\n"
            'cmd "${arr[@]}"\n'
        )
        errs = repo_lint.lint_bash32_source(script, "shift.sh")
        self.assertTrue(any("mapfile" in e for e in errs), errs)
        self.assertTrue(any("unguarded array expansion" in e for e in errs), errs)

    def test_bash32_double_quoted_apostrophe_does_not_hide_array_expansion(self) -> None:
        script = '#!/usr/bin/env bash\nset -u\necho "don\'t fail ${arr[@]}"\n'
        errs = repo_lint.lint_bash32_source(script, "quote.sh")
        self.assertTrue(any("unguarded array expansion" in e for e in errs), errs)

    def test_bash32_set_u_scoped_to_single_command_and_cleared_by_set_plus_u(self) -> None:
        # `curl -u` after `set -e;` must NOT activate nounset.
        curl_u = (
            "#!/usr/bin/env bash\n"
            "set -e; curl -u user:pass https://example.com\n"
            'cmd "${arr[@]}"\n'
        )
        self.assertEqual(repo_lint.lint_bash32_source(curl_u, "curl.sh"), [])

        # `set +u` and `set +o nounset` must clear nounset.
        cleared = (
            "#!/usr/bin/env bash\n"
            "set -u\n"
            "set +u\n"
            'cmd "${arr[@]}"\n'
            "set -o nounset\n"
            "set +o nounset\n"
            'cmd "${arr[@]}"\n'
        )
        self.assertEqual(repo_lint.lint_bash32_source(cleared, "cleared.sh"), [])

        # `set -- -u` sets positional arg, not nounset.
        pos_arg = '#!/usr/bin/env bash\nset -- -u foo\ncmd "${arr[@]}"\n'
        self.assertEqual(repo_lint.lint_bash32_source(pos_arg, "pos.sh"), [])

        # Chained `set -e && set -u` DOES activate nounset.
        chained = '#!/usr/bin/env bash\nset -e && set -u\ncmd "${arr[@]}"\n'
        errs = repo_lint.lint_bash32_source(chained, "chained.sh")
        self.assertTrue(any("unguarded array expansion" in e for e in errs), errs)

    def test_bash32_quoted_strings_do_not_false_positive(self) -> None:
        script = (
            "#!/usr/bin/env bash\n"
            'echo "do not use mapfile or coproc or wait -n on macOS"\n'
            "echo 'declare -A map=() [[ -v FOO ]] ${arr[-1]} ${var@Q}'\n"
        )
        self.assertEqual(repo_lint.lint_bash32_source(script, "strings.sh"), [])

    def test_bash32_detects_additional_bash4_constructs(self) -> None:
        cases = [
            ("[[ -v FOO ]]\n", "[[ -v"),
            ('echo "${arr[-1]}"\n', "negative array subscript"),
            ("declare -i -A map=()\n", "variable attribute"),
            ("local -r -g x=1\n", "variable attribute"),
            ("declare -g FOO=1\n", "variable attribute"),
            ('echo "${var@Q}"\n', "parameter transformation"),
            ("wait -n\n", "wait -n"),
            ("read -r -i default val\n", "read -i"),
            ("shopt -s globstar\n", "shopt"),
        ]
        for snippet, expected in cases:
            with self.subTest(snippet=snippet.strip()):
                errs = repo_lint.lint_bash32_source(snippet, "case.sh")
                self.assertTrue(
                    any(expected in e for e in errs),
                    f"expected {expected!r} in {errs}",
                )

        # Bash 3.2 safe counterparts must pass cleanly.
        safe = (
            "#!/usr/bin/env bash\n"
            "local -a arr=()\n"
            "local -r x=1\n"
            'wait "$pid"\n'
            "IFS= read -r line\n"
            'echo "${!prefix@}"\n'
            '[[ -n "$x" ]]; grep -v foo bar\n'
        )
        self.assertEqual(repo_lint.lint_bash32_source(safe, "safe.sh"), [])

    def test_comby_rules_lint_prefix_suffix_and_typed_holes(self) -> None:
        prefixes = repo_lint.collect_prefix_constants(ROOT)
        self.assertIn("TRIE_WIDTH", prefixes)

        bad = "% TRIE_WIDTH ==> % (TRIE_WIDTH - 1)\n"
        errs = repo_lint.lint_comby_rules_source(bad, prefixes, "test.rules")
        self.assertTrue(any("TRIE_WIDTH" in e for e in errs), errs)

        good = "% TRIE_WIDTH:[b~[^A-Za-z0-9_]] ==> % (TRIE_WIDTH - 1):[b]\n"
        self.assertEqual(repo_lint.lint_comby_rules_source(good, prefixes, "test.rules"), [])

        # Long hole name and alternate negated identifier class must also be accepted.
        good_long = (
            "% TRIE_WIDTH:[boundary_char_after_const~[^a-zA-Z0-9_]] "
            "==> % (TRIE_WIDTH - 1):[boundary_char_after_const]\n"
        )
        self.assertEqual(repo_lint.lint_comby_rules_source(good_long, prefixes, "test.rules"), [])

        # Typed comby hole `:[x:e]` must bind `x` cleanly on LHS.
        typed_hole = ":[x:e] + 1 ==> :[x]\n"
        self.assertEqual(repo_lint.lint_comby_rules_source(typed_hole, prefixes, "test.rules"), [])

        # Unbound RHS hole must be rejected.
        bad_hole = ":[[recv]].put_u64(:[args]) ==> :[[rcv]].put_u64_le(:[args])\n"
        errs = repo_lint.lint_comby_rules_source(bad_hole, prefixes, "test.rules")
        self.assertTrue(any("unbound comby hole" in e and "rcv" in e for e in errs), errs)

        # Suffix collision at start of pattern must be rejected; left-bounded accepted.
        suffixes = {"FOO": ["MAX_FOO"]}
        bad_suffix = "FOO + 1 ==> FOO\n"
        errs = repo_lint.lint_comby_rules_source(bad_suffix, {}, "test.rules", suffixes)
        self.assertTrue(any("left-anchored" in e and "FOO" in e for e in errs), errs)

        good_suffix = "<< FOO + 1 ==> << FOO\n"
        self.assertEqual(
            repo_lint.lint_comby_rules_source(good_suffix, {}, "test.rules", suffixes), []
        )

    def test_check_comby_rules_require_comby_fails_closed_when_missing(self) -> None:
        with mock.patch.object(repo_lint.shutil, "which", return_value=None):
            errs = repo_lint.check_comby_rules(ROOT, require_comby=True)
        self.assertTrue(any("--require-comby" in e for e in errs), errs)

    def test_check_comby_rules_surfaces_nonzero_exit_and_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "salt" / "src").mkdir(parents=True)
            (root / "salt" / "src" / "demo.rs").write_text("fn f() {}\n", encoding="utf-8")
            pack_dir = root / "mutants" / "operators" / "demo"
            pack_dir.mkdir(parents=True)
            (pack_dir / "manifest.toml").write_text(
                'name = "demo"\n'
                'description = "Demo"\n'
                'targets = ["salt/src/demo.rs"]\n'
                'rules = "demo.rules"\n',
                encoding="utf-8",
            )
            (pack_dir / "demo.rules").write_text("fn f() ==> fn g()\n", encoding="utf-8")
            fake_fail = subprocess.CompletedProcess(
                args=["comby"], returncode=1, stdout="", stderr="fatal matcher error\n"
            )
            with (
                mock.patch.object(repo_lint.shutil, "which", return_value="/usr/bin/comby"),
                mock.patch.object(repo_lint.subprocess, "run", return_value=fake_fail),
            ):
                errs = repo_lint.check_comby_rules(root, require_comby=True)
            self.assertTrue(any("fatal matcher error" in e for e in errs), errs)

    @unittest.skipUnless(shutil.which("comby"), "comby binary required for live comby test")
    def test_check_comby_rules_live_custom_root_and_existing_literal_hole(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "salt" / "src").mkdir(parents=True)
            (root / "salt" / "src" / "demo.rs").write_text(
                "// pre-existing literal :[not_a_hole] in comment\n"
                "pub fn f(mut v: Vec<u8>) { v.sort(); }\n",
                encoding="utf-8",
            )
            pack_dir = root / "mutants" / "operators" / "demo"
            pack_dir.mkdir(parents=True)
            (pack_dir / "manifest.toml").write_text(
                'name = "demo"\n'
                'description = "Demo"\n'
                'targets = ["salt/src/demo.rs"]\n'
                'rules = "demo.rules"\n',
                encoding="utf-8",
            )
            # Clean rewrite: pre-existing `:[not_a_hole]` in `prod` must NOT false-positive.
            (pack_dir / "demo.rules").write_text(":[[recv]].sort(); ==>\n", encoding="utf-8")
            self.assertEqual(repo_lint.check_comby_rules(root, require_comby=True), [])

            # Unbound hole in replacement: both static and live rewrite checks catch it.
            (pack_dir / "demo.rules").write_text(
                ":[[recv]].sort(); ==> :[[rcv]].sort();\n", encoding="utf-8"
            )
            errs = repo_lint.check_comby_rules(root, require_comby=True)
            self.assertTrue(any("unexpanded `:[` hole" in e for e in errs), errs)

    def test_check_configs_yaml_flow_block_matrix_and_cargo_mutants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "salt" / "src").mkdir(parents=True)
            (root / "salt" / "src" / "a.rs").write_text("pub fn a() {}\n", encoding="utf-8")
            pack_dir = root / "mutants" / "operators" / "demo"
            pack_dir.mkdir(parents=True)
            (pack_dir / "demo.rules").write_text("a ==> b\n", encoding="utf-8")
            (pack_dir / "manifest.toml").write_text(
                'name = "demo"\n'
                'description = "Demo"\n'
                'targets = ["salt/src/a.rs"]\n'
                'rules = "demo.rules"\n',
                encoding="utf-8",
            )
            (root / ".cargo").mkdir()
            # Valid cargo-mutants keys like `all_features` / `output` must NOT be rejected.
            (root / ".cargo" / "mutants.toml").write_text(
                'all_features = true\noutput = "out"\nexclude_globs = ["salt/src/a.rs"]\n',
                encoding="utf-8",
            )
            wf = root / ".github" / "workflows" / "mutation.yml"
            wf.parent.mkdir(parents=True)

            # Inline flow list
            wf.write_text(
                "jobs:\n  spec-gate-sweep:\n    strategy:\n      matrix:\n"
                "        pack: [demo]\n",
                encoding="utf-8",
            )
            self.assertEqual(repo_lint.check_configs(root), [])

            # Block sequence
            wf.write_text(
                "jobs:\n  spec-gate-sweep:\n    strategy:\n      matrix:\n"
                "        pack:\n"
                "          - demo\n",
                encoding="utf-8",
            )
            self.assertEqual(repo_lint.check_configs(root), [])

            # Mismatched block sequence fails
            wf.write_text(
                "jobs:\n  spec-gate-sweep:\n    strategy:\n      matrix:\n"
                "        pack:\n"
                "          - other\n",
                encoding="utf-8",
            )
            errs = repo_lint.check_configs(root)
            self.assertTrue(any("spec-gate-sweep matrix" in e for e in errs), errs)

            # Dead exclude_glob still fails
            wf.write_text(
                "jobs:\n  spec-gate-sweep:\n    strategy:\n      matrix:\n"
                "        pack: [demo]\n",
                encoding="utf-8",
            )
            (root / ".cargo" / "mutants.toml").write_text(
                'exclude_globs = ["salt/src/nonexistent.rs"]\n', encoding="utf-8"
            )
            errs = repo_lint.check_configs(root)
            self.assertTrue(any("dead exclude_glob" in e for e in errs), errs)

    def test_discover_hand_rolled_codecs_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "salt" / "src"
            (src_dir / "state" / "state_tests").mkdir(parents=True)
            (src_dir / "trie" / "trie_tests").mkdir(parents=True)
            (src_dir / "proof").mkdir(parents=True)

            # `*_tests` directories must be excluded.
            (src_dir / "state" / "state_tests" / "helper.rs").write_text(
                "impl Serialize for StateTestOnly {}\n", encoding="utf-8"
            )
            (src_dir / "trie" / "trie_tests" / "helper.rs").write_text(
                "impl Serialize for TrieTestOnly {}\n", encoding="utf-8"
            )

            # Codec placed right after out-of-line `#[cfg(test)] mod test_utils;` must be found.
            (src_dir / "proof" / "mod.rs").write_text(
                "#[cfg(test)]\nmod test_utils;\n\nimpl Serialize for AfterTestMod {}\n",
                encoding="utf-8",
            )

            # Multi-line impl, nested generics, fully-qualified serde::ser/de, block comments,
            # and crate::/self::/super:: prefixes in #[serde(*with = "...")].
            (src_dir / "codecs_edge.rs").write_text(
                """
/*
impl Serialize for CommentedOut {}
#[serde(with = "ghost_serde")]
*/
impl
    Serialize
    for MultiLineCodec
{}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for NestedWrap<T> {}
impl serde::ser::Serialize for FqSer {}
impl<'de> serde::de::Deserialize<'de> for FqDe {}

pub struct Holder {
    #[serde(with = "crate::proof::crate_prefixed_serde")]
    a: u8,
    #[serde(deserialize_with = "super::super_serde::deserialize")]
    b: u8,
    #[serde(serialize_with = "self::self_serde::serialize")]
    c: u8,
}
""",
                encoding="utf-8",
            )

            found = repo_lint.discover_hand_rolled_codecs(src_dir)
            self.assertEqual(
                found,
                {
                    "AfterTestMod",
                    "MultiLineCodec",
                    "NestedWrap",
                    "FqSer",
                    "FqDe",
                    "crate_prefixed_serde",
                    "super_serde",
                    "self_serde",
                },
            )

    def test_check_serde_registry_verifies_test_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "salt" / "src"
            tests_dir = root / "salt" / "tests"
            src_dir.mkdir(parents=True)
            tests_dir.mkdir(parents=True)

            (src_dir / "lib.rs").write_text(
                """
impl Serialize for Foo {}
impl Compact for Key {}
pub mod my_serde {}
pub struct Bar {
    #[serde(deserialize_with = "priv_deser")]
    pub raw: [u8; 4],
}
""",
                encoding="utf-8",
            )

            # Dead const array with no test-body references MUST fail.
            (tests_dir / "serde_roundtrip.rs").write_text(
                """
const EXERCISED_CODECS: &[&str] = &[
    "Compact:Key",
    "Foo",
    "my_serde",
    "priv_deser",
];

struct UnusedWrap(#[serde(with = "my_serde")] u8);

#[test]
fn dummy() {
    // Foo Key my_serde priv_deser Bar
    assert!(true);
}
""",
                encoding="utf-8",
            )
            errs = repo_lint.check_serde_registry(root)
            self.assertTrue(any("not referenced inside any `#[test]` body" in e for e in errs), errs)
            for name in ("Compact:Key", "Foo", "my_serde", "priv_deser"):
                self.assertTrue(any(name in e for e in errs), (name, errs))

            # Properly exercised in #[test] bodies MUST pass.
            (tests_dir / "serde_roundtrip.rs").write_text(
                """
const EXERCISED_CODECS: &[&str] = &[
    "Compact:Key",
    "Foo",
    "my_serde",
    "priv_deser",
];

struct UsedWrap(#[serde(with = "my_serde")] u8);

#[test]
fn exercises_all() {
    let _ = bincode::serde::decode_from_slice::<Foo, _>(&[], standard());
    let _ = bincode::serde::decode_from_slice::<UsedWrap, _>(&[], standard());
    let _ = bincode::serde::decode_from_slice::<Bar, _>(&[], standard());
    let _ = Key::from_compact(&[], 0);
}
""",
                encoding="utf-8",
            )
            self.assertEqual(repo_lint.check_serde_registry(root), [])

    def test_stale_doc_references_relative_and_external_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "README.md").write_text(
                "# Demo\n\n"
                "External [see upstream AGENTS.md](https://example.com/AGENTS.md).\n"
                "See mutants/operators/README.md.\n",
                encoding="utf-8",
            )
            (t / "salt").mkdir()
            (t / "salt" / "README.md").write_text(
                "Root: [root](../README.md)\n"
                "Missing relative: [bad](./REVIEW.md) and [bad2](../AGENTS.md)\n",
                encoding="utf-8",
            )

            stale = repo_lint.check_stale_doc_references(t)
            self.assertTrue(any("mutants/operators/README.md" in e for e in stale), stale)
            self.assertTrue(any("./REVIEW.md" in e for e in stale), stale)
            self.assertTrue(any("../AGENTS.md" in e for e in stale), stale)
            # External link label and valid `../README.md` must NOT false-positive.
            self.assertFalse(any("README.md:3:" in e for e in stale), stale)
            self.assertFalse(any("salt/README.md:1:" in e for e in stale), stale)

    def test_markdown_doctests_variants_rustdoc_scope_and_git_tracking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "salt" / "src").mkdir(parents=True)
            (t / "salt" / "src" / "lib.rs").write_text(
                '#![doc = include_str!("../README.md")]\n', encoding="utf-8"
            )
            # Root README is NOT rustdoc-included, so ignore fences there are untouched.
            (t / "README.md").write_text(
                "# Root\n\n```rust,ignore\nlet not_compiled = 1;\n```\n", encoding="utf-8"
            )
            (t / "salt" / "README.md").write_text(
                "# salt\n\n"
                "```rust\nlet ok = 1;\n```\n"
                "````text\n```rust,ignore\nnot a real fence inside 4-backtick block\n```\n````\n"
                "```ignore\nlet a = 1;\n```\n"
                "```rust,ignore\nlet b = 2;\n```\n"
                "```ignore,rust\nlet c = 3;\n```\n"
                "~~~rust,ignore\nlet d = 4;\n~~~\n"
                "~~~ignore\nlet e = 5;\n~~~\n",
                encoding="utf-8",
            )

            md_errs = repo_lint.check_markdown_doctests(t)
            self.assertEqual(len(md_errs), 5, md_errs)
            self.assertTrue(all(e.startswith("salt/README.md:") for e in md_errs), md_errs)

            # Initialize a git repo and verify untracked files are ignored via `git ls-files`.
            subprocess.run(["git", "init", "-q"], cwd=t, check=True)
            (t / "salt" / "README.md").write_text(
                "# salt\n\n```rust\nlet ok = 1;\n```\n", encoding="utf-8"
            )
            (t / "salt" / "untracked.md").write_text(
                "```rust,ignore\nlet untracked = 1;\n```\n", encoding="utf-8"
            )
            (t / "salt" / "src" / "extra.rs").write_text(
                '#[doc = include_str!("../untracked.md")]\npub struct X;\n', encoding="utf-8"
            )
            subprocess.run(
                ["git", "add", "salt/src/lib.rs", "salt/src/extra.rs", "salt/README.md"],
                cwd=t,
                check=True,
            )
            self.assertEqual(repo_lint.check_markdown_doctests(t), [])

    def test_mutation_test_sh_empty_diff_smoke_under_system_bash(self) -> None:
        bash_bin = "/bin/bash" if Path("/bin/bash").is_file() else shutil.which("bash")
        self.assertIsNotNone(bash_bin)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "mutants_out"
            env = dict(os.environ)
            env["OUT_DIR"] = str(out_dir)
            # Diff HEAD against HEAD: exercises script startup, default_jobs,
            # nounset handling, and ensure_results under host /bin/bash (bash 3.2
            # rules are enforced statically by `lint_bash32_source`).
            res = subprocess.run(
                [bash_bin, str(ROOT / "scripts" / "mutation_test.sh"), "diff", "HEAD"],
                cwd=ROOT,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertTrue((out_dir / "mutants.out" / "caught.txt").is_file())
            self.assertTrue((out_dir / "mutants.out" / "missed.txt").is_file())


if __name__ == "__main__":
    unittest.main()
