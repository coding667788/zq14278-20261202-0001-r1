"""跨区通路正反向审查的测试。

主图（7 区 / 10 边 / 12 规则 / 8 声明）：
  - S1(api, A→E)：去程 E1-E2-E3-E4，回程 E5-E6-E7，白名单同层覆盖 → 已允许
  - S2(web, A→E)：局部白名单（层级 2）盖不住层级 1 的严格拒绝 RQ1 → 已拒绝
  - S3(api, A→E)：去程许可少了隔离区 D 的回执 → 资料不足
对照图（4 区）：手工推导 X 已拒绝（N2，证据 M3-M4）、Y 已允许。
"""
import json
import unittest
from dataclasses import replace
from pathlib import Path

from crosszone import Checker, verify
from crosszone.checker import ALLOWED, DENIED, INSUFFICIENT
from crosszone.model import load_graph

FIXTURES = Path(__file__).resolve().parent.parent / "crosszone" / "fixtures"


def load(name):
    return load_graph(json.loads((FIXTURES / name).read_text(encoding="utf-8")))


class MainGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = load("main_graph.json")
        cls.checker = Checker(cls.graph)

    def test_fixture_limits(self):
        """图限制：7 区、10 边、12 规则、8 声明。"""
        g = self.graph
        self.assertEqual(len(g.zones), 7)
        self.assertEqual(len(g.edges), 10)
        self.assertEqual(len(g.rules), 12)
        self.assertEqual(len(g.manifests) + len(g.permits), 8)

    def test_allowed_forward_and_return(self):
        r = self.checker.check("S1")
        self.assertEqual(r.status, ALLOWED)
        self.assertEqual(r.forward_path, ("E1", "E2", "E3", "E4"))
        self.assertEqual(r.return_path, ("E5", "E6", "E7"))

    def test_single_complete_return(self):
        """三条候选回程中只有一条完整：R2 不连续，R3 内部重复经过 E。"""
        candidates = {
            "R1": ["E5", "E6", "E7"],   # E→G→F→A，完整
            "R2": ["E5", "E9"],         # E9 为 C→G，接不上 G
            "R3": ["E10", "E4"],        # E→D→E，重复经过 E 且不到 A
        }
        outcomes = {name: self.checker.check("S1", return_path=path)
                    for name, path in candidates.items()}
        allowed = [n for n, r in outcomes.items() if r.status == ALLOWED]
        self.assertEqual(allowed, ["R1"])
        self.assertEqual(outcomes["R2"].status, INSUFFICIENT)
        self.assertIn("不连续", outcomes["R2"].reason)
        self.assertEqual(outcomes["R3"].status, INSUFFICIENT)
        self.assertIn("重复", outcomes["R3"].reason)

    def test_local_whitelist_override_fails(self):
        """S2 的局部白名单（D，层级 2）盖不住层级 1 的严格拒绝 RQ1。

        去程第 3 跳（E3）与回程第 3 跳（E7，规则 RR1）同为最短证据，
        等长按边号取 E3。
        """
        r = self.checker.check("S2")
        self.assertEqual(r.status, DENIED)
        self.assertEqual(r.rule_id, "RQ1")
        self.assertEqual(r.direction, "request")
        self.assertEqual(r.evidence, ("E1", "E2", "E3"))

    def test_missing_quarantine_receipt(self):
        """S3 去程许可少了隔离区 D 的回执（E3 一跳）→ 资料不足。"""
        r = self.checker.check("S3")
        self.assertEqual(r.status, INSUFFICIENT)
        self.assertIn("D", r.reason)
        self.assertIn("E3", r.reason)

    def test_verifier_accepts_all_main_results(self):
        for sid in ("S1", "S2", "S3"):
            result = self.checker.check(sid)
            ok, findings = verify(self.graph, result)
            self.assertTrue(ok, f"{sid}: {findings}")

    def test_verifier_rejects_tampered(self):
        result = self.checker.check("S2")
        cases = [
            replace(result, rule_id="RQ3"),                 # 来源规则被改
            replace(result, evidence=("E1",)),              # 证据被截短
            replace(result, status=ALLOWED),                # 结论被改成放行
            replace(result, forward_path=("E1", "E8")),     # 路径不连续
        ]
        for i, tampered in enumerate(cases):
            ok, findings = verify(self.graph, tampered)
            self.assertFalse(ok, f"case {i} 应被校验器拦下")
            self.assertTrue(findings)


class MiniGraphTests(unittest.TestCase):
    """4 区手工对照：P→Q→R→S 去程，S→P 回程，R 为隔离区。"""

    @classmethod
    def setUpClass(cls):
        cls.graph = load("mini_graph.json")
        cls.checker = Checker(cls.graph)

    def test_hand_computed_denied(self):
        """手工推导：X 去程 M2 进入 R，回执齐全；N1 被白名单（R，层级 1）同层
        覆盖 → 去程通过。回程 M4 到 P 命中 N2，无白名单 → 已拒绝，
        证据为 M4 一跳。"""
        r = self.checker.check("X")
        self.assertEqual(r.status, DENIED)
        self.assertEqual(r.rule_id, "N2")
        self.assertEqual(r.direction, "return")
        self.assertEqual(r.evidence, ("M4",))
        ok, findings = verify(self.graph, r)
        self.assertTrue(ok, findings)

    def test_hand_computed_allowed(self):
        """手工推导：Y 属 h 组，两条规则都不匹配 → 已允许。"""
        r = self.checker.check("Y")
        self.assertEqual(r.status, ALLOWED)
        ok, findings = verify(self.graph, r)
        self.assertTrue(ok, findings)


if __name__ == "__main__":
    unittest.main()
