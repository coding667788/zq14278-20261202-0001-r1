"""数据模型：区域、有向边、拒绝规则、服务与声明（许可 / 服务清单）。"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Zone:
    id: str
    quarantine: bool = False  # 隔离区：进入的每一跳都要该区审查回执


@dataclass(frozen=True)
class Edge:
    id: str
    src: str
    dst: str  # 有向：src -> dst


@dataclass(frozen=True)
class Rule:
    """拒绝规则。按服务组、方向、优先序、层级生效。"""

    id: str
    group: str      # 服务组，"*" 表示全部
    direction: str  # "request" 去程 | "return" 回程
    src: str        # 起点区，"*" 通配
    dst: str        # 终点区，"*" 通配
    priority: int   # 优先序，数值小先生效
    level: int      # 层级：1=全局，2=局部
    kind: str       # "general" 一般拒绝 | "strict" 严格拒绝（不可被白名单覆盖）


@dataclass(frozen=True)
class WhitelistEntry:
    """终点白名单条目：仅能覆盖同层的一般拒绝。"""

    zone: str
    level: int


@dataclass(frozen=True)
class Manifest:
    """服务清单。"""

    id: str
    service: str
    whitelist: tuple[WhitelistEntry, ...] = ()


@dataclass(frozen=True)
class Permit:
    """请求许可或返回许可：声明一条通路及沿途隔离区的审查回执。"""

    id: str
    service: str
    direction: str            # "request" | "return"
    path: tuple[str, ...]     # 边号序列
    receipts: frozenset[str]  # 已取得审查回执的隔离区


@dataclass(frozen=True)
class Service:
    id: str
    group: str
    src: str
    dst: str


@dataclass
class Graph:
    zones: dict[str, Zone]
    edges: dict[str, Edge]
    rules: list[Rule]
    services: dict[str, Service]
    manifests: dict[str, Manifest]            # service -> 服务清单
    permits: dict[tuple[str, str], Permit]    # (service, direction) -> 许可


def load_graph(data: dict) -> Graph:
    zones = {z["id"]: Zone(z["id"], z.get("quarantine", False)) for z in data["zones"]}
    edges = {e["id"]: Edge(e["id"], e["src"], e["dst"]) for e in data["edges"]}
    rules = [Rule(**r) for r in data["rules"]]
    services = {s["id"]: Service(**s) for s in data["services"]}
    manifests: dict[str, Manifest] = {}
    permits: dict[tuple[str, str], Permit] = {}
    for d in data["declarations"]:
        if d["type"] == "manifest":
            wl = tuple(WhitelistEntry(w["zone"], w["level"]) for w in d.get("whitelist", []))
            manifests[d["service"]] = Manifest(d["id"], d["service"], wl)
        elif d["type"] in ("request_permit", "return_permit"):
            direction = "request" if d["type"] == "request_permit" else "return"
            permits[(d["service"], direction)] = Permit(
                d["id"], d["service"], direction,
                tuple(d["path"]), frozenset(d.get("receipts", [])),
            )
        else:
            raise ValueError(f"未知声明类型: {d['type']}")
    return Graph(zones, edges, rules, services, manifests, permits)


def load_graph_file(path: str | Path) -> Graph:
    return load_graph(json.loads(Path(path).read_text(encoding="utf-8")))
