"""No sockets, state discovery or daemon."""
import unittest
from unittest.mock import Mock

from uniodeck import BaselineDiffReport, UnioDeckClient, compute_baseline_diff
from uniodeck.yaml_runner import YamlRegressionRunner


class TestOutcome(unittest.TestCase):
    def test_run(self):
        client = object.__new__(UnioDeckClient)
        good = dict(device_id="d", build_tag="b", suite_name="s", run_id="r", complete=True,
                    status="pass", recovery="not_required", passed=1, failed=0, skipped=0,
                    crash_delta=0, avc_delta=0)
        from uniodeck.outcome import _digest
        good.update(simulated=True, stage_count=1, metric_count=1,
                    steps=[dict(index=0, action="cold_boot", name="boot", ok=True, skipped=False)],
                    capture=dict(start=1, end=102, plan=[["cold_boot", "boot", {}]],
                                 stage=[0, "REBOOTING_WAIT", "HMOS_ONLINE", 100],
                                 samples={"fps_primary": [60000, 100, 1, 0]}))
        good["result_sha256"] = _digest(good)
        for change in ({}, {"stage_count": 0}, {"metric_count": 0}, {"result_sha256": ""}, {"recovery": "pending"}, {"status": "fail"}, {"failed": True},
                       {"skipped": 1}, {"passed": 0}, {"complete": False}, {"ok": False}):
            client._request = Mock(return_value={**good, **change})
            result = client.run_regression("d", build_tag="b")
            self.assertIs(result["ok"], not change)
            client._request.assert_called_once()

    def test_legacy(self):
        for payload in ({}, {"verdict": "PASS"}, {"verdict": "?"}, {"overall_verdict": "PASS"}):
            parsed = BaselineDiffReport.from_api_response(payload)
            self.assertEqual(parsed.to_dict()["verdict"], "INCONCLUSIVE")

    def test_performance(self):
        for a, b, expected in [({}, {}, "INCONCLUSIVE"), ({"fps": 0}, {"fps": 1}, "INCONCLUSIVE"),
                               ({"soc_pct": 85}, {"soc_pct": 30}, "INCONCLUSIVE"),
                               ({"battery_mv": 4100}, {"battery_mv": 4000}, "INCONCLUSIVE"),
                               ({"fps": 60}, {"fps": 60}, "PASS"),
                               ({"fps": 60}, {"fps": 30}, "REGRESSION")]:
            self.assertEqual(compute_baseline_diff("d", "a", "b", a, b).verdict, expected)

    def test_empty_local_suite(self):
        client = Mock()
        client.device_status.return_value = {"crash_count": 0, "avc_count": 0}
        result = YamlRegressionRunner(client).run({"steps": []}, device_id="d")
        self.assertFalse(result.ok)
        self.assertEqual(result.status, "fail")


class DisplayComparison(__import__("unittest").TestCase):
    def test_per_display_validation(self):
        from uniodeck.baseline import BenchmarkMetric as M, compute_baseline_diff as diff
        main, slow, aux = M("fps_primary", 60), M("fps_primary", 1), M("fps_primary", 60, display_id=1)
        report = diff("d", "a", "b", [main, aux], [slow, aux])
        self.assertEqual(report.verdict, "REGRESSION")
        self.assertEqual([(m.display_id, m.verdict) for m in report.metrics], [(0,"REGRESSION"),(1,"PASS")])
        for malformed in [[slow,main], [M("fps_primary",1001)], [M("fps_primary",float("nan"))]]:
            self.assertEqual(diff("d","a","b",[main],malformed).verdict, "INCONCLUSIVE")
        self.assertEqual(diff("d","a","b",{"cold_boot_ms":100},{"cold_boot_ms":-1}).verdict, "INCONCLUSIVE")


class StrictBenchmarkImport(unittest.TestCase):
    def test_import_is_atomic(self):
        from uniodeck.baseline import parse_benchmark_json as parse
        for change in ({"higher_is_better": "false"}, {"higher_is_better": True},
                       {"display_id": 0.9}, {"display_id": -1}, {"display_id": False},
                       {"value": True}, {"value": float("nan")}, {"value": float("inf")}):
            row = {"value": 200, **change}
            for payload in ({"metrics": [{"name": "fps_primary", "value": 60},
                                         {"name": "cold_boot_ms", **row}]},
                            {"fps_primary": 60, "cold_boot_ms": row}):
                with self.subTest(payload=payload), self.assertRaises(ValueError):
                    parse(payload)
        for payload in ({"metrics": [{"name": "fps", "value": 60}, None]},
                        {"fps_primary": 60, "broken": None}, '{"fps":1,"fps":60}'):
            with self.assertRaises(ValueError):
                parse(payload)

    def test_direction_and_fault_types(self):
        from uniodeck.baseline import BenchmarkMetric, parse_benchmark_json
        for build in (lambda n: [BenchmarkMetric("cold_boot_ms", n)],
                      lambda n: parse_benchmark_json({"cold_boot_ms": {"value": n}}),
                      lambda n: parse_benchmark_json({"metrics": [
                          {"name": "cold_boot_ms", "value": n, "higher_is_better": False}]})):
            self.assertEqual(compute_baseline_diff("d", "a", "b", build(100), build(200)).verdict,
                             "REGRESSION")
        for key in ("avc_delta", "boot_crash_delta"):
            for count in (True, float("nan"), 0.5, -1):
                result = compute_baseline_diff("d", "a", "b", {"fps": 60}, {"fps": 60},
                                               **{key: count})
                self.assertEqual(result.verdict, "INCONCLUSIVE")

    def test_categories_do_not_change_measurement_semantics(self):
        from uniodeck.baseline import BenchmarkMetric as M, parse_benchmark_json as parse

        def verdict(a, b):
            return compute_baseline_diff("d", "a", "b", a, b).verdict

        for leaf, a, b, expected in (
            ("fps_primary", 60, 1, "REGRESSION"),
            ("cold_boot_ms", 100, 200, "REGRESSION"),
            ("soc_pct", 30, 85, "INCONCLUSIVE"),
            ("battery_mv", 3000, 4100, "INCONCLUSIVE"),
        ):
            path = "latency." + leaf
            for build in (lambda v: {path: v}, lambda v: {"latency": {leaf: v}},
                          lambda v: [M(path, v)], lambda v: parse({"metrics": [{"name": path, "value": v}]})):
                self.assertEqual(verdict(build(a), build(b)), expected)
        for item in ({"display": {"fps_primary": 1001}}, {"a.cold_boot_ms": -1},
                     {"a": {"fps": 60}, "a.fps": 60}, {"a..fps": 60},
                     {"a.fps": {"value": 60, "higher_is_better": False}}):
            with self.assertRaises(ValueError):
                parse(item)
        self.assertEqual(verdict({"a.work": 2}, {"a.work": 2}), "INCONCLUSIVE")
        self.assertEqual(verdict([M("a.work", 2, higher_is_better=True)],
                                 [M("a.work", 3, higher_is_better=True)]), "PASS")
        self.assertEqual(verdict({"a.fps": 60}, {"b.fps": 60}), "INCONCLUSIVE")
