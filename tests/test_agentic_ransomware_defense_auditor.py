import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import agentic_ransomware_defense_auditor as auditor

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load(name):
    return json.loads((EXAMPLES / f"sample-{name}.json").read_text())


class TestCatalog(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(sum(c.weight for c in auditor.CONTROLS), 100)

    def test_control_ids_unique(self):
        ids = [c.control_id for c in auditor.CONTROLS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_control_has_field_mapping(self):
        for c in auditor.CONTROLS:
            self.assertIn(c.control_id, auditor.FIELD_FOR_CONTROL)

    def test_six_layers_present(self):
        self.assertEqual({c.layer for c in auditor.CONTROLS}, set(auditor.LAYERS))

    def test_layer_weights(self):
        expected = {"identity": 15, "tools": 25, "approvals": 15,
                    "filesystem": 20, "network": 12, "monitoring": 13}
        for layer, total in expected.items():
            self.assertEqual(
                sum(c.weight for c in auditor.CONTROLS if c.layer == layer), total)


class TestScoring(unittest.TestCase):
    def test_hardened_scores_100_a(self):
        r = auditor.evaluate(load("hardened"))
        self.assertEqual((r["score"], r["grade"], r["verdict"]),
                         (100, "A", "HARDENED"))
        self.assertEqual(r["failed"], [])
        self.assertEqual(r["blast_radius_risk"], "LOW")

    def test_exposed_scores_0_f(self):
        r = auditor.evaluate(load("exposed"))
        self.assertEqual((r["score"], r["grade"], r["verdict"]),
                         (0, "F", "WIDE OPEN"))
        self.assertEqual(len(r["failed"]), len(auditor.CONTROLS))
        self.assertEqual(r["blast_radius_risk"], "CRITICAL")

    def test_mixed_scores_45_d(self):
        r = auditor.evaluate(load("mixed"))
        self.assertEqual((r["score"], r["grade"]), (45, "D"))
        self.assertEqual(len(r["failed"]), 14)

    def test_grade_boundaries(self):
        for score, grade in [(100, "A"), (90, "A"), (89, "B"), (75, "B"),
                             (74, "C"), (60, "C"), (59, "D"), (40, "D"),
                             (39, "F"), (0, "F")]:
            self.assertEqual(auditor.grade_for(score), grade)

    def test_missing_fields_are_unsafe(self):
        r = auditor.evaluate({"agent_name": "empty"})
        self.assertEqual(r["score"], 0)
        self.assertEqual(len(r["missing_fields"]), len(auditor.CONTROLS))

    def test_missing_section_is_unsafe_not_crash(self):
        cfg = load("hardened")
        del cfg["network"]
        r = auditor.evaluate(cfg)
        self.assertEqual(r["score"], 88)
        self.assertEqual(len(r["missing_fields"]), 3)

    def test_shell_access_costs_seven(self):
        cfg = load("hardened")
        cfg["tools"]["shell_access"] = True
        self.assertEqual(auditor.evaluate(cfg)["score"], 93)

    def test_write_scope_none_passes(self):
        cfg = load("hardened")
        cfg["tools"]["file_write_scope"] = "none"
        self.assertEqual(auditor.evaluate(cfg)["score"], 100)

    def test_write_scope_unrestricted_fails(self):
        cfg = load("hardened")
        cfg["tools"]["file_write_scope"] = "unrestricted"
        self.assertEqual(auditor.evaluate(cfg)["score"], 94)

    def test_invalid_write_scope_raises(self):
        cfg = load("hardened")
        cfg["tools"]["file_write_scope"] = "everywhere"
        with self.assertRaises(ValueError):
            auditor.evaluate(cfg)

    def test_non_bool_raises(self):
        cfg = load("hardened")
        cfg["identity"]["scoped_credentials"] = "yes"
        with self.assertRaises(ValueError):
            auditor.evaluate(cfg)

    def test_non_object_config_raises(self):
        with self.assertRaises(ValueError):
            auditor.evaluate([1, 2, 3])

    def test_failed_controls_carry_fix_and_mitre(self):
        for r in auditor.evaluate(load("exposed"))["failed"]:
            self.assertTrue(r["recommendation"])
            self.assertTrue(r["mitre"].startswith("T"))

    def test_layer_scores_add_to_total(self):
        r = auditor.evaluate(load("mixed"))
        self.assertEqual(sum(s["earned"] for s in r["layers"].values()),
                         r["score"])


class TestRenderingAndCli(unittest.TestCase):
    def test_text_render_mentions_score(self):
        text = auditor.render_text(auditor.evaluate(load("mixed")))
        self.assertIn("45/100", text)
        self.assertIn("EXPOSED", text)

    def test_csv_has_header_plus_24_rows(self):
        rows = auditor.render_csv(auditor.evaluate(load("hardened"))).strip().splitlines()
        self.assertEqual(len(rows), 25)

    def test_cli_hardened_exit_zero(self):
        self.assertEqual(auditor.main([str(EXAMPLES / "sample-hardened.json")]), 0)

    def test_cli_fail_below_exit_two(self):
        self.assertEqual(auditor.main(
            [str(EXAMPLES / "sample-exposed.json"), "--fail-below", "60"]), 2)

    def test_cli_fail_below_passes_when_met(self):
        self.assertEqual(auditor.main(
            [str(EXAMPLES / "sample-hardened.json"), "--fail-below", "60"]), 0)

    def test_cli_missing_file_exit_one(self):
        self.assertEqual(auditor.main(["/nonexistent/config.json"]), 1)

    def test_cli_list_controls(self):
        self.assertEqual(auditor.main(["--list-controls"]), 0)

    def test_sample_outputs_match_fresh_run(self):
        for name in ("hardened", "mixed", "exposed"):
            recorded = (EXAMPLES / f"sample-{name}-output.txt").read_text()
            fresh = auditor.render_text(auditor.evaluate(load(name)))
            self.assertEqual(recorded, fresh)

    def test_evaluate_does_not_mutate_config(self):
        cfg = load("mixed")
        snapshot = copy.deepcopy(cfg)
        auditor.evaluate(cfg)
        self.assertEqual(cfg, snapshot)


class TestVerdictsAndLayers(unittest.TestCase):
    def test_verdict_boundaries(self):
        cases = [(90, "HARDENED"), (75, "MOSTLY HARDENED"),
                 (60, "PARTIALLY EXPOSED"), (40, "EXPOSED"),
                 (39, "WIDE OPEN")]
        for score, verdict in cases:
            self.assertEqual(auditor.verdict_for(score)[0], verdict)

    def test_each_missing_layer_costs_its_weight(self):
        weights = {"identity": 15, "tools": 25, "approvals": 15,
                   "filesystem": 20, "network": 12, "monitoring": 13}
        for layer, weight in weights.items():
            cfg = load("hardened")
            del cfg[layer]
            self.assertEqual(auditor.evaluate(cfg)["score"], 100 - weight)

    def test_backup_admin_access_costs_four(self):
        cfg = load("hardened")
        cfg["tools"]["backup_admin_access"] = True
        self.assertEqual(auditor.evaluate(cfg)["score"], 96)

    def test_no_immutable_backups_costs_five(self):
        cfg = load("hardened")
        cfg["filesystem"]["immutable_backups"] = False
        self.assertEqual(auditor.evaluate(cfg)["score"], 95)

    def test_approval_timeout_open_costs_four(self):
        cfg = load("hardened")
        cfg["approvals"]["approval_timeout_denies"] = False
        self.assertEqual(auditor.evaluate(cfg)["score"], 96)

    def test_unrestricted_internet_costs_four(self):
        cfg = load("hardened")
        cfg["network"]["unrestricted_internet"] = True
        self.assertEqual(auditor.evaluate(cfg)["score"], 96)

    def test_unnamed_agent_gets_default_name(self):
        self.assertEqual(auditor.evaluate({})["agent_name"], "unnamed-agent")

    def test_json_report_is_serialisable(self):
        json.dumps(auditor.evaluate(load("mixed")))

    def test_csv_marks_failed_rows(self):
        csv_text = auditor.render_csv(auditor.evaluate(load("exposed")))
        self.assertEqual(csv_text.count(",false,"), 24)

    def test_cli_json_format(self):
        self.assertEqual(auditor.main(
            [str(EXAMPLES / "sample-mixed.json"), "--format", "json"]), 0)

    def test_cli_csv_format(self):
        self.assertEqual(auditor.main(
            [str(EXAMPLES / "sample-mixed.json"), "--format", "csv"]), 0)

    def test_every_recommendation_is_plain_language(self):
        for c in auditor.CONTROLS:
            self.assertTrue(c.recommendation.endswith("."))
            self.assertGreater(len(c.recommendation), 20)


if __name__ == "__main__":
    unittest.main()
