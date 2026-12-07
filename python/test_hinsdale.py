"""Tests for the Python wrapper. Run from the repository root:

    python3 python/test_hinsdale.py

The Rust-backed tests need `cargo build --release --bin hinsdale-cli` first
and are skipped, loudly, when the binary is absent.
"""
import os
import sys
import unittest
import warnings
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import hinsdale  # noqa: E402
from hinsdale import Hinsdale  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"
BINARY = ROOT / "target" / "release" / "hinsdale-cli"


def fixture(name: str) -> str:
    return (FIXTURES / f"{name}.runtime.hex").read_text().strip()


class FallbackIsHonest(unittest.TestCase):
    """Without the binary, the wrapper must not pass off a byte scan as analysis."""

    def setUp(self):
        # Hide every way of finding the binary.
        self._saved = (hinsdale._BINARY, hinsdale._BINARY_ALT, os.environ.get("HINSDALE_CLI"))
        hinsdale._BINARY = Path("/nonexistent/hinsdale-cli")
        hinsdale._BINARY_ALT = None
        os.environ.pop("HINSDALE_CLI", None)
        self._path = os.environ.get("PATH", "")
        os.environ["PATH"] = ""

    def tearDown(self):
        hinsdale._BINARY, hinsdale._BINARY_ALT, cli = self._saved
        if cli is not None:
            os.environ["HINSDALE_CLI"] = cli
        os.environ["PATH"] = self._path

    def fallback(self) -> Hinsdale:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            return Hinsdale()

    def test_falling_back_warns(self):
        with self.assertWarns(RuntimeWarning) as w:
            Hinsdale()
        self.assertIn("NO security analysis", str(w.warning))

    def test_strict_refuses_to_fall_back(self):
        with self.assertRaises(RuntimeError):
            Hinsdale(strict=True)

    def test_vulnerable_contract_is_not_reported_clean(self):
        # The exact failure this fixes: a reentrant vault came back risk=0.
        r = self.fallback().analyze(fixture("reentrant_vault"))
        self.assertFalse(r.analyzed)
        self.assertIsNone(r.risk_score, "an unanalyzed contract must not score 0")
        self.assertIn("NOT ANALYZED", r.summary())
        self.assertNotIn("risk=0", r.summary())

    def test_fallback_never_claims_complete_coverage(self):
        r = self.fallback().analyze(fixture("reentrant_vault"))
        self.assertFalse(r.security.dataflow_complete)
        self.assertIsNone(r.security.unresolved_jumps)

    def test_comparing_unanalyzed_risk_fails_loudly(self):
        r = self.fallback().analyze(fixture("reentrant_vault"))
        with self.assertRaises(TypeError):
            _ = r.risk_score > 50

    def test_fallback_still_recovers_selectors(self):
        # What the fallback CAN do, it still does.
        r = self.fallback().analyze(fixture("hinsdale_receiver"))
        self.assertEqual(len(r.functions), 9)


@unittest.skipUnless(BINARY.exists(), f"Rust binary not built at {BINARY}")
class RustBackend(unittest.TestCase):

    def test_default_constructor_finds_the_built_binary(self):
        # This used to look in python/target/release and silently fall back.
        with warnings.catch_warnings():
            warnings.simplefilter("error", RuntimeWarning)  # any fallback = failure
            h = Hinsdale()
        self.assertTrue(h.backend.startswith("Rust"), h.backend)

    def test_reentrancy_reaches_python(self):
        r = Hinsdale().analyze(fixture("reentrant_vault"))
        self.assertTrue(r.analyzed)
        self.assertIn("SSTORE_AFTER_CALL", [f.pattern for f in r.findings])
        self.assertGreater(r.risk_score, 0)

    def test_coverage_reaches_python(self):
        # A fully explored contract says so...
        r = Hinsdale().analyze(fixture("reentrant_vault"))
        self.assertTrue(r.security.dataflow_complete)
        self.assertEqual(r.security.unresolved_jumps, 0)
        # ...and one with a jump to a computed target does not:
        # CALLVALUE; JUMP — the target cannot be resolved.
        r = Hinsdale().analyze("3456")
        self.assertFalse(r.security.dataflow_complete)
        self.assertEqual(r.security.unresolved_jumps, 1)
        self.assertEqual(r.raw["security"]["dataflow_complete"], r.security.dataflow_complete)

    def test_older_cli_output_still_parses(self):
        # A hinsdale-cli built before coverage reporting omits these fields.
        # Missing must read as "not known complete", not raise KeyError.
        r = Hinsdale().analyze(fixture("reentrant_vault"))
        data = dict(r.raw)
        data["security"] = {k: v for k, v in data["security"].items()
                            if k not in ("dataflow_complete", "unresolved_jumps")}
        old = hinsdale._parse_report(data)
        self.assertFalse(old.security.dataflow_complete)
        self.assertIsNone(old.security.unresolved_jumps)
        self.assertEqual([f.pattern for f in old.findings], [f.pattern for f in r.findings])

    def test_env_var_overrides_discovery(self):
        os.environ["HINSDALE_CLI"] = str(BINARY)
        try:
            self.assertIn(str(BINARY), Hinsdale().backend)
        finally:
            del os.environ["HINSDALE_CLI"]


if __name__ == "__main__":
    unittest.main(verbosity=2)
