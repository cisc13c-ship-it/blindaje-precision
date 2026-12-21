import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from blindaje_precision import InputError, analyze, render_text  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

BASE = {
    "business": "Demo Shop",
    "nodes": [
        {"id": "gmail", "kind": "email", "criticality": 5, "compromised": True},
        {"id": "facebook", "kind": "social", "criticality": 4},
        {"id": "whatsapp", "kind": "messaging", "criticality": 4},
        {"id": "catalog", "kind": "sales", "criticality": 3},
    ],
    "edges": [
        {"from": "gmail", "to": "facebook", "weight": 0.9},
        {"from": "facebook", "to": "catalog", "weight": 0.8},
        {"from": "whatsapp", "to": "catalog", "weight": 0.7},
    ],
    "checks": {"session_review": True, "domain_verified": True},
}


class AnalyzeTests(unittest.TestCase):
    def test_demo_score_red_and_projection(self):
        r = analyze(copy.deepcopy(BASE))
        self.assertEqual(r["score"], 10)
        self.assertEqual(r["band"], "RED")
        self.assertEqual(r["projected_score_after_top3"], 60)  # 10+20+15+15

    def test_cascade_probabilities(self):
        r = analyze(copy.deepcopy(BASE))
        exp = {e["id"]: e["exposure"] for e in r["exposed"]}
        self.assertEqual(exp["gmail"], 1.0)
        self.assertAlmostEqual(exp["facebook"], 0.9)
        self.assertAlmostEqual(exp["catalog"], 0.72)
        self.assertNotIn("whatsapp", exp)

    def test_all_checks_green_100(self):
        d = copy.deepcopy(BASE)
        d["checks"] = {k: True for k in [
            "mfa_email", "mfa_social", "unique_passwords", "recovery_email",
            "admin_minimal", "backup_admin", "whatsapp_pin",
            "session_review", "domain_verified"]}
        r = analyze(d)
        self.assertEqual((r["score"], r["band"], r["top_actions"]), (100, "GREEN", []))

    def test_missing_checks_earn_zero(self):
        d = copy.deepcopy(BASE); d["checks"] = {}
        self.assertEqual(analyze(d)["score"], 0)

    def test_unknown_check_ignored_and_reported(self):
        d = copy.deepcopy(BASE); d["checks"]["magic_shield"] = True
        r = analyze(d)
        self.assertEqual(r["score"], 10)
        self.assertEqual(r["unknown_checks_ignored"], ["magic_shield"])

    def test_cycle_terminates_with_max_product(self):
        d = {"nodes": [{"id": "a", "compromised": True}, {"id": "b"}, {"id": "c"}],
             "edges": [{"from": "a", "to": "b", "weight": 0.5},
                       {"from": "b", "to": "a", "weight": 1},
                       {"from": "b", "to": "c", "weight": 0.5},
                       {"from": "c", "to": "b", "weight": 1}]}
        exp = {e["id"]: e["exposure"] for e in analyze(d)["exposed"]}
        self.assertEqual(exp, {"a": 1.0, "b": 0.5, "c": 0.25})

    def test_duplicate_edges_keep_max_weight(self):
        d = copy.deepcopy(BASE)
        d["edges"].append({"from": "gmail", "to": "facebook", "weight": 0.1})
        r = analyze(d)
        self.assertEqual(r["edge_count"], 3)
        self.assertAlmostEqual({e["id"]: e["exposure"] for e in r["exposed"]}["facebook"], 0.9)

    def test_self_loop_ignored_and_counted(self):
        d = copy.deepcopy(BASE)
        d["edges"].append({"from": "gmail", "to": "gmail"})
        r = analyze(d)
        self.assertEqual(r["self_loops_ignored"], 1)

    def test_seeds_merge_with_compromised(self):
        d = copy.deepcopy(BASE); d["seeds"] = ["whatsapp", "whatsapp"]
        r = analyze(d)
        self.assertEqual(r["seeds"], ["gmail", "whatsapp"])

    def test_single_point_ranking(self):
        r = analyze(copy.deepcopy(BASE))
        self.assertEqual(r["single_points_of_failure"][0]["id"], "gmail")

    def test_deterministic_output(self):
        self.assertEqual(analyze(copy.deepcopy(BASE)), analyze(copy.deepcopy(BASE)))

    def test_unicode_ids(self):
        d = {"nodes": [{"id": "correo-ñ", "compromised": True}, {"id": "tienda-🚀"}],
             "edges": [{"from": "correo-ñ", "to": "tienda-🚀"}]}
        self.assertEqual(len(analyze(d)["exposed"]), 2)

    def test_zero_criticality_no_division_by_zero(self):
        d = {"nodes": [{"id": "a", "criticality": 0, "compromised": True}]}
        self.assertEqual(analyze(d)["exposure_pct"], 0.0)

    def test_text_render(self):
        self.assertIn("10/100 RED", render_text(analyze(copy.deepcopy(BASE))))


class HostileInputTests(unittest.TestCase):
    def assert_bad(self, data):
        with self.assertRaises(InputError):
            analyze(data)

    def test_top_level_not_object(self): self.assert_bad([1, 2])
    def test_nodes_missing(self): self.assert_bad({})
    def test_nodes_empty(self): self.assert_bad({"nodes": []})
    def test_duplicate_node(self):
        self.assert_bad({"nodes": [{"id": "a"}, {"id": " a "}]})
    def test_empty_id(self): self.assert_bad({"nodes": [{"id": "  "}]})
    def test_id_too_long(self): self.assert_bad({"nodes": [{"id": "x" * 65}]})
    def test_id_control_chars(self): self.assert_bad({"nodes": [{"id": "a\nb"}]})
    def test_criticality_bool_rejected(self):
        self.assert_bad({"nodes": [{"id": "a", "criticality": True}]})
    def test_criticality_out_of_range(self):
        self.assert_bad({"nodes": [{"id": "a", "criticality": 99}]})
    def test_criticality_nan_rejected(self):
        self.assert_bad({"nodes": [{"id": "a", "criticality": float("nan")}]})
    def test_compromised_not_bool(self):
        self.assert_bad({"nodes": [{"id": "a", "compromised": "yes"}]})
    def test_edge_unknown_node(self):
        self.assert_bad({"nodes": [{"id": "a"}],
                         "edges": [{"from": "a", "to": "ghost"}]})
    def test_edge_weight_zero(self):
        self.assert_bad({"nodes": [{"id": "a"}, {"id": "b"}],
                         "edges": [{"from": "a", "to": "b", "weight": 0}]})
    def test_edge_weight_above_one(self):
        self.assert_bad({"nodes": [{"id": "a"}, {"id": "b"}],
                         "edges": [{"from": "a", "to": "b", "weight": 1.5}]})
    def test_edge_weight_string(self):
        self.assert_bad({"nodes": [{"id": "a"}, {"id": "b"}],
                         "edges": [{"from": "a", "to": "b", "weight": "0.5"}]})
    def test_check_not_bool(self):
        self.assert_bad({"nodes": [{"id": "a"}], "checks": {"mfa_email": 1}})
    def test_seed_unknown(self):
        self.assert_bad({"nodes": [{"id": "a"}], "seeds": ["ghost"]})
    def test_too_many_nodes(self):
        self.assert_bad({"nodes": [{"id": str(i)} for i in range(501)]})
    def test_business_too_long(self):
        self.assert_bad({"nodes": [{"id": "a"}], "business": "x" * 121})


class CliTests(unittest.TestCase):
    def run_cli(self, stdin, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "blindaje_precision.py"), *args],
            input=stdin, capture_output=True, text=True, timeout=10)

    def test_cli_json_stdin(self):
        p = self.run_cli(json.dumps(BASE))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["score"], 10)

    def test_cli_text(self):
        p = self.run_cli(json.dumps(BASE), "--format", "text")
        self.assertIn("RED", p.stdout)

    def test_cli_invalid_json_clean_error_no_traceback(self):
        p = self.run_cli("{not json")
        self.assertEqual(p.returncode, 2)
        self.assertIn("error:", p.stderr)
        self.assertNotIn("Traceback", p.stderr)

    def test_cli_nan_constant_rejected(self):
        p = self.run_cli('{"nodes":[{"id":"a","criticality":NaN}]}')
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("Traceback", p.stderr)

    def test_cli_missing_file_clean_error(self):
        p = self.run_cli("", str(ROOT / "nope.json"))
        self.assertEqual(p.returncode, 2)
        self.assertNotIn("Traceback", p.stderr)

    def test_cli_example_file(self):
        p = self.run_cli("", str(ROOT / "examples" / "demo-shop.json"))
        self.assertEqual(p.returncode, 0, p.stderr)

    def assert_clean_reject(self, payload, *args):
        p = self.run_cli(payload, *args)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("error:", p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        self.assertEqual(len(p.stderr.strip().splitlines()), 1)

    def test_cli_giant_integer_no_traceback(self):
        self.assert_clean_reject(
            '{"nodes":[{"id":"a","criticality":1' + "0" * 5000 + "}]}")

    def test_cli_deep_nesting_no_traceback(self):
        self.assert_clean_reject("[" * 10000 + "]" * 10000)

    def test_cli_lone_surrogate_no_traceback(self):
        self.assert_clean_reject(
            '{"nodes":[{"id":"a\\ud800","compromised":true}]}')

    def test_cli_terminal_injection_rejected(self):
        self.assert_clean_reject(
            '{"business":"Shop\\u001b[31mFAKE\\nInjected",'
            '"nodes":[{"id":"a"}]}', "--format", "text")

    def test_cli_duplicate_keys_rejected(self):
        self.assert_clean_reject(
            '{"nodes":[{"id":"a"}],'
            '"checks":{"mfa_email":false,"mfa_email":true}}')

    def test_cli_oversized_file_rejected_bounded(self):
        import tempfile
        with tempfile.NamedTemporaryFile("wb", suffix=".json") as fh:
            fh.seek(5_000_000)
            fh.write(b"{}")
            fh.flush()
            p = self.run_cli("", fh.name)
        self.assertEqual(p.returncode, 2)
        self.assertIn("exceeds", p.stderr)
        self.assertNotIn("Traceback", p.stderr)


if __name__ == "__main__":
    unittest.main()
