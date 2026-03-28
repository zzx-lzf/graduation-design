"""
图谱增量差异计算
计算自某时间戳以来新增/修改的节点和边，供前端增量更新
"""
import time
from datetime import datetime
from typing import Optional


def compute_graph_diff(driver, since_timestamp: str) -> dict:
    """
    返回自 since_timestamp 以来新增或修改的节点和边
    since_timestamp: ISO 格式字符串，如 "2026-03-23T10:00:00"
    """
    new_nodes = []
    new_edges = []

    try:
        with driver.session() as s:
            # 查询 last_seen >= since 的节点
            node_res = s.run(
                "MATCH (n) WHERE n.last_seen >= $since "
                "RETURN elementId(n) AS eid, labels(n) AS labels, properties(n) AS props "
                "LIMIT 500",
                since=since_timestamp
            )
            for r in node_res:
                labels = r["labels"]
                props = dict(r["props"])
                label = labels[0] if labels else "Host"
                name = props.get("ip") or props.get("name") or props.get("script_id") or r["eid"]
                new_nodes.append({
                    "id": r["eid"], "label": name, "type": label,
                    "props": props, "is_new": True,
                })

            # 查询 last_seen >= since 的边
            edge_res = s.run(
                "MATCH (a)-[r]->(b) WHERE r.last_seen >= $since "
                "RETURN elementId(a) AS src, elementId(b) AS dst, type(r) AS rtype "
                "LIMIT 1000",
                since=since_timestamp
            )
            for r in edge_res:
                new_edges.append({
                    "source": r["src"], "target": r["dst"],
                    "type": r["rtype"], "is_new": True,
                })
    except Exception as e:
        return {"error": str(e), "nodes": [], "edges": [], "timestamp": since_timestamp}

    return {
        "nodes": new_nodes,
        "edges": new_edges,
        "node_count": len(new_nodes),
        "edge_count": len(new_edges),
        "since": since_timestamp,
        "computed_at": datetime.now().isoformat(),
    }


def apply_diff_to_frontend(diff: dict) -> dict:
    """
    将 compute_graph_diff 结果转换为前端可消费的增量更新格式
    前端收到后：新节点绿色闪烁淡入，新边高亮显示
    """
    return {
        "type": "graph_diff",
        "add_nodes": diff.get("nodes", []),
        "add_edges": diff.get("edges", []),
        "node_count": diff.get("node_count", 0),
        "edge_count": diff.get("edge_count", 0),
        "timestamp": diff.get("computed_at"),
    }
