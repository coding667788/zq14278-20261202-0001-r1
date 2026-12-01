"""校验器：独立复核审查结论的终点、方向、来源规则与路径。

有意不复用 Checker 的实现，以自己的逻辑重算，作为交叉核对。
"""
from __future__ import annotations

from .checker import ALLOWED, DENIED, INSUFFICIENT, Result, edge_sort_key
from .model import Graph


def _path_check(graph: Graph, path, start: str, end: str) -> str | None:
    if not path:
        return "空通路"
    for eid in path:
        if eid not in graph.edges:
            return f"未知边 {eid}"
    edges = [graph.edges[e] for e in path]
    for prev, nxt in zip(edges, edges[1:]):
        if prev.dst != nxt.src:
            return f"边 {nxt.id} 方向不接续"
    seq = [edges[0].src] + [e.dst for e in edges]
    if len(set(seq)) != len(seq):
        return "通路内部重复经过同一区"
    if seq[0] != start or seq[-1] != end:
        return f"端点不符（应为 {start}→{end}）"
    return None


def _doc_problem(graph: Graph, svc, fwd, ret) -> str | None:
    if svc.id not in graph.manifests:
        return "缺少服务清单"
    for direction, path in (("request", fwd), ("return", ret)):
        permit = graph.permits.get((svc.id, direction))
        if permit is None or tuple(permit.path) != tuple(path):
            return f"{direction} 许可缺失或未覆盖通路"
        for eid in path:
            edge = graph.edges[eid]
            if graph.zones[edge.dst].quarantine and edge.dst not in permit.receipts:
                return f"隔离区 {edge.dst} 缺少审查回执（边 {eid}）"
    return None


def _first_conflict(graph: Graph, svc, fwd, ret):
    manifest = graph.manifests.get(svc.id)
    whitelist = {(w.zone, w.level) for w in manifest.whitelist} if manifest else set()
    conflicts = []
    for direction, path in (("request", fwd), ("return", ret)):
        for i, eid in enumerate(path):
            edge = graph.edges[eid]
            matches = []
            for rule in graph.rules:
                if rule.direction != direction:
                    continue
                if rule.group not in (svc.group, "*"):
                    continue
                if rule.src not in ("*", edge.src) or rule.dst not in ("*", edge.dst):
                    continue
                specific = 0 if rule.group == svc.group else 1
                matches.append(((rule.priority, rule.level, specific, rule.id), rule))
            matches.sort(key=lambda t: t[0])
            for _, rule in matches:
                if rule.kind == "general" and (edge.dst, rule.level) in whitelist:
                    continue
                conflicts.append((i + 1, edge_sort_key(eid), rule.id,
                                  tuple(path[: i + 1]), direction))
                break
    if not conflicts:
        return None
    conflicts.sort(key=lambda c: (c[0], c[1]))
    _, _, rule_id, evidence, direction = conflicts[0]
    return rule_id, evidence, direction


def verify(graph: Graph, result: Result) -> tuple[bool, list[str]]:
    """复核结论。返回 (是否通过, 问题列表)。"""
    findings: list[str] = []
    svc = graph.services.get(result.service)
    if svc is None:
        return False, ["未知服务"]

    # 终点、方向、路径（资料不足的结论可能只有部分通路，空段跳过）
    for direction, path, start, end in (
        ("request", result.forward_path, svc.src, svc.dst),
        ("return", result.return_path, svc.dst, svc.src),
    ):
        if not path and result.status == INSUFFICIENT:
            continue
        prob = _path_check(graph, path, start, end)
        if prob:
            findings.append(f"{direction} 路径问题：{prob}")
    if findings:
        return False, findings

    # 来源规则与结论一致性
    if result.status == DENIED:
        rule = next((r for r in graph.rules if r.id == result.rule_id), None)
        if rule is None:
            findings.append(f"来源规则 {result.rule_id} 不存在")
        else:
            if not result.evidence:
                findings.append("缺少证据链")
            else:
                last = graph.edges[result.evidence[-1]]
                if rule.direction != result.direction:
                    findings.append("规则方向与结论方向不符")
                if rule.group not in (svc.group, "*"):
                    findings.append("规则服务组不符")
                if rule.src not in ("*", last.src) or rule.dst not in ("*", last.dst):
                    findings.append("规则与证据末跳边不符")
        expected = _first_conflict(graph, svc, result.forward_path, result.return_path)
        if expected is None:
            findings.append("复核未发现任何冲突")
        elif expected != (result.rule_id, tuple(result.evidence), result.direction):
            findings.append(f"复核首个冲突为 {expected[0]}，证据 {expected[1]}")
    elif result.status == ALLOWED:
        if _doc_problem(graph, svc, result.forward_path, result.return_path):
            findings.append("复核发现资料不足，不应放行")
        if _first_conflict(graph, svc, result.forward_path, result.return_path):
            findings.append("复核发现存在冲突，不应放行")
    elif result.status == INSUFFICIENT:
        if not _doc_problem(graph, svc, result.forward_path, result.return_path):
            findings.append("复核未发现资料缺口")
    else:
        findings.append(f"未知结论状态 {result.status}")
    return (not findings, findings)
