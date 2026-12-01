"""审查器：对给定服务的去程与回程逐边核对。

结论分三类：已允许（allowed）、已拒绝（denied）、资料不足（insufficient）。
遇首个冲突返回规则与最短证据；证据等长时按边号小者优先。
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .model import Graph, Manifest, Rule, Service

ALLOWED = "allowed"
DENIED = "denied"
INSUFFICIENT = "insufficient"

DIRECTION_LABEL = {"request": "去程", "return": "回程"}


def edge_sort_key(edge_id: str):
    """边号排序键：取编号尾部数字比较，无数字则按字典序。"""
    m = re.search(r"(\d+)$", edge_id)
    if m:
        return (0, int(m.group(1)), edge_id)
    return (1, 0, edge_id)


@dataclass
class Result:
    service: str
    status: str
    rule_id: str | None = None        # 命中规则（已拒绝时）
    evidence: tuple[str, ...] = ()    # 最短证据：从通路起点到冲突跳的边号序列
    direction: str | None = None      # 冲突所在方向
    reason: str = ""
    forward_path: tuple[str, ...] = ()
    return_path: tuple[str, ...] = ()


def path_problem(graph: Graph, service: Service, direction: str, path) -> str | None:
    """通路形态校验：边存在、方向接续、内部不重复经过同一区、端点正确。

    不同通路之间允许经过同一中间区，但每条通路内部不允许重复。
    """
    if not path:
        return "空通路"
    for eid in path:
        if eid not in graph.edges:
            return f"未知边 {eid}"
    edges = [graph.edges[e] for e in path]
    for prev, nxt in zip(edges, edges[1:]):
        if prev.dst != nxt.src:
            return f"通路在边 {nxt.id} 处不连续"
    seq = [edges[0].src] + [e.dst for e in edges]
    if len(set(seq)) != len(seq):
        return "通路内部重复经过同一区"
    start, end = (service.src, service.dst) if direction == "request" else (service.dst, service.src)
    if seq[0] != start or seq[-1] != end:
        return f"通路端点不符（应为 {start}→{end}）"
    return None


class Checker:
    def __init__(self, graph: Graph):
        self.graph = graph

    def check(self, service_id: str, forward_path=None, return_path=None) -> Result:
        """核查一个服务的去程与回程。

        默认取许可中声明的通路；也可显式给定正/反向通路（如候选回程），
        此时仍要求对应许可覆盖该通路。
        """
        g = self.graph
        svc = g.services.get(service_id)
        if svc is None:
            return Result(service_id, INSUFFICIENT, reason="未知服务")
        req_permit = g.permits.get((service_id, "request"))
        ret_permit = g.permits.get((service_id, "return"))
        fwd = tuple(forward_path) if forward_path is not None else (
            req_permit.path if req_permit else None)
        ret = tuple(return_path) if return_path is not None else (
            ret_permit.path if ret_permit else None)
        base = dict(forward_path=fwd or (), return_path=ret or ())

        # 第一阶段：资料核验——服务清单、请求许可、返回许可分别校验，
        # 进入隔离区的每一跳都要有该区审查回执。
        manifest = g.manifests.get(service_id)
        if manifest is None:
            return Result(service_id, INSUFFICIENT, reason="缺少服务清单", **base)
        for direction, path, permit in (
            ("request", fwd, req_permit),
            ("return", ret, ret_permit),
        ):
            label = DIRECTION_LABEL[direction]
            if path is None:
                return Result(service_id, INSUFFICIENT, reason=f"缺少{label}许可", **base)
            prob = path_problem(g, svc, direction, path)
            if prob:
                return Result(service_id, INSUFFICIENT, reason=f"{label}通路无效：{prob}", **base)
            if permit is None or tuple(permit.path) != tuple(path):
                return Result(service_id, INSUFFICIENT, reason=f"{label}许可未覆盖该通路", **base)
            for eid in path:
                edge = g.edges[eid]
                if g.zones[edge.dst].quarantine and edge.dst not in permit.receipts:
                    return Result(
                        service_id, INSUFFICIENT,
                        reason=f"{label}进入隔离区 {edge.dst} 缺少审查回执（边 {eid}）",
                        **base,
                    )

        # 第二阶段：拒绝规则——逐边核对，收集正反两向的全部冲突。
        conflicts = []
        for direction, path in (("request", fwd), ("return", ret)):
            for i, eid in enumerate(path):
                rule = self._effective_deny(svc, manifest, direction, g.edges[eid])
                if rule is not None:
                    conflicts.append(
                        (i + 1, edge_sort_key(eid), rule, tuple(path[: i + 1]), direction))
        if conflicts:
            # 最短证据优先，等长按边号。
            conflicts.sort(key=lambda c: (c[0], c[1]))
            _, _, rule, evidence, direction = conflicts[0]
            return Result(
                service_id, DENIED, rule_id=rule.id, evidence=evidence, direction=direction,
                reason=f"命中规则 {rule.id}（{DIRECTION_LABEL[direction]}第 {len(evidence)} 跳）",
                **base,
            )
        return Result(service_id, ALLOWED, reason="去程与回程均通过", **base)

    def _effective_deny(self, svc: Service, manifest: Manifest,
                        direction: str, edge) -> Rule | None:
        """按服务组、方向、优先序、层级取首个未被终点白名单覆盖的拒绝规则。"""
        candidates = []
        for rule in self.graph.rules:
            if rule.direction != direction:
                continue
            if rule.group not in (svc.group, "*"):
                continue
            if rule.src not in ("*", edge.src) or rule.dst not in ("*", edge.dst):
                continue
            specific = 0 if rule.group == svc.group else 1  # 组内规则先于通配
            candidates.append(((rule.priority, rule.level, specific, rule.id), rule))
        candidates.sort(key=lambda t: t[0])
        whitelist = {(w.zone, w.level) for w in manifest.whitelist}
        for _, rule in candidates:
            # 终点白名单仅能覆盖同层一般拒绝。
            if rule.kind == "general" and (edge.dst, rule.level) in whitelist:
                continue
            return rule
        return None
