"""
攻击路径推理: 基于图遍历的真实路径推理
- BFS 从高风险节点出发，沿高风险边扩展，找出最可能的攻击传播路径
- 社区发现识别攻击集群
"""
import torch
import numpy as np
from torch_geometric.data import Data
from collections import defaultdict, deque


def build_adj(edge_index: torch.Tensor, n_nodes: int) -> dict:
    adj = defaultdict(list)
    edges = edge_index.t().tolist()
    for u, v in edges:
        adj[u].append(v)
    return adj


def bfs_attack_path(start: int, adj: dict, risk_scores: torch.Tensor,
                    risk_threshold: float = 0.5, max_depth: int = 6) -> list[int]:
    """
    从 start 节点 BFS，只沿风险分 >= threshold 的节点扩展
    返回按风险降序排列的路径节点列表
    """
    visited = {start}
    queue = deque([(start, [start])])
    best_path = [start]
    best_score = risk_scores[start].item()

    while queue:
        node, path = queue.popleft()
        if len(path) >= max_depth:
            continue
        for nb in adj.get(node, []):
            if nb in visited:
                continue
            if risk_scores[nb].item() < risk_threshold:
                continue
            visited.add(nb)
            new_path = path + [nb]
            path_score = sum(risk_scores[n].item() for n in new_path) / len(new_path)
            if path_score > best_score:
                best_score = path_score
                best_path = new_path
            queue.append((nb, new_path))

    return best_path


def louvain_simple(edge_index: torch.Tensor, n_nodes: int, iterations: int = 10) -> dict:
    community = {i: i for i in range(n_nodes)}
    edges = edge_index.t().tolist()
    adj = defaultdict(set)
    for u, v in edges:
        adj[u].add(v)
        adj[v].add(u)

    for _ in range(iterations):
        changed = False
        for node in range(n_nodes):
            if not adj[node]:
                continue
            neighbor_communities = defaultdict(int)
            for nb in adj[node]:
                neighbor_communities[community[nb]] += 1
            best = max(neighbor_communities, key=neighbor_communities.get)
            if best != community[node]:
                community[node] = best
                changed = True
        if not changed:
            break
    return community


def find_risky_clusters(
    data: Data,
    risk_scores: torch.Tensor,
    node_ids: list[str],
    risk_threshold: float = 0.6,
) -> list[dict]:
    """
    1. 社区发现分组
    2. 计算每个社区的平均风险分
    3. 对高风险社区，用 BFS 推理真实攻击路径
    """
    n = data.num_nodes
    community = louvain_simple(data.edge_index, n)
    adj = build_adj(data.edge_index, n)

    comm_nodes = defaultdict(list)
    for node_idx, comm_id in community.items():
        comm_nodes[comm_id].append(node_idx)

    results = []
    for comm_id, members in comm_nodes.items():
        if len(members) < 2:
            continue
        scores = risk_scores[members]
        avg_risk = float(scores.mean())
        if avg_risk < risk_threshold:
            continue

        # 找最高风险节点作为攻击起点
        start_idx = members[scores.argmax().item()]

        # BFS 推理攻击路径
        path_indices = bfs_attack_path(
            start_idx, adj, risk_scores,
            risk_threshold=risk_threshold * 0.8,
            max_depth=8,
        )

        top_nodes = sorted(members, key=lambda i: risk_scores[i].item(), reverse=True)[:5]

        results.append({
            "community_id": comm_id,
            "size": len(members),
            "avg_risk": round(avg_risk, 3),
            "top_nodes": [{"id": node_ids[i], "risk": round(risk_scores[i].item(), 3)}
                          for i in top_nodes],
            "attack_chain": [node_ids[i] for i in path_indices],  # BFS 真实路径
        })

    results.sort(key=lambda x: x["avg_risk"], reverse=True)
    return results


if __name__ == "__main__":
    x = torch.randn(20, 9)
    edge_index = torch.tensor([
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5]
    ])
    data = Data(x=x, edge_index=edge_index)
    risk_scores = torch.rand(20)
    risk_scores[5:10] = 0.8

    node_ids = [f"192.168.1.{i}" for i in range(20)]
    clusters = find_risky_clusters(data, risk_scores, node_ids)

    for c in clusters:
        print(f"社区 {c['community_id']}: 平均风险={c['avg_risk']}, 节点数={c['size']}")
        print(f"  BFS攻击路径: {' -> '.join(c['attack_chain'])}")
