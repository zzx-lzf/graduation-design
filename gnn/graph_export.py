"""
Neo4j → PyG Data 导出
将图数据库中的节点/边转换为PyTorch Geometric格式
"""
import torch
from torch_geometric.data import Data
from neo4j import GraphDatabase
import numpy as np

# 节点类型编码
NODE_TYPE_MAP = {"Host": 0, "Service": 1, "Domain": 2, "Vuln": 3}

# 边类型编码
EDGE_TYPE_MAP = {"RUNS": 0, "CONNECTS": 1, "QUERIES": 2,
                 "RESOLVES_TO": 3, "HAS_VULN": 4, "HTTP_REQ": 5}


def _encode_ip(ip: str) -> list[float]:
    """IP地址编码为4维特征"""
    try:
        parts = [int(x) / 255.0 for x in ip.split(".")]
        return parts if len(parts) == 4 else [0.0] * 4
    except Exception:
        return [0.0] * 4


def export_pyg(driver, limit=5000) -> tuple[Data, dict]:
    """
    返回: (pyg_data, meta)
    meta包含 node_id_map: {neo4j_element_id -> tensor_index}
    """
    with driver.session() as s:
        # 查询所有节点
        node_res = s.run(
            "MATCH (n) RETURN elementId(n) AS eid, labels(n) AS labels, properties(n) AS props "
            f"LIMIT {limit}"
        )
        nodes_raw = [(r["eid"], r["labels"], r["props"]) for r in node_res]

        # 查询所有边
        edge_res = s.run(
            "MATCH (a)-[r]->(b) RETURN elementId(a) AS src, elementId(b) AS dst, "
            f"type(r) AS rtype, properties(r) AS props LIMIT {limit * 5}"
        )
        edges_raw = [(r["src"], r["dst"], r["rtype"], r["props"]) for r in edge_res]

    # 构建节点索引映射
    node_id_map = {eid: idx for idx, (eid, _, _) in enumerate(nodes_raw)}
    n = len(nodes_raw)

    # 节点特征矩阵 [n, 9]
    # 特征: [type_onehot(4), ip_encoding(4), is_malicious(1)]
    x = np.zeros((n, 9), dtype=np.float32)
    node_ids = []  # 存储IP或名称，用于结果映射

    for idx, (eid, labels, props) in enumerate(nodes_raw):
        label = labels[0] if labels else "Host"
        type_idx = NODE_TYPE_MAP.get(label, 0)
        x[idx, type_idx] = 1.0  # one-hot类型

        ip = props.get("ip", "")
        node_ids.append(ip or props.get("name", eid))

        # IP 地址编码为 4 维特征 (dim 4-7)
        x[idx, 4:8] = _encode_ip(ip)

        # 已知恶意标记
        x[idx, 8] = float(props.get("is_malicious", 0))

    # 边索引 [2, E] + 边类型
    src_list, dst_list, etype_list = [], [], []
    for src_eid, dst_eid, rtype, props in edges_raw:
        if src_eid in node_id_map and dst_eid in node_id_map:
            src_list.append(node_id_map[src_eid])
            dst_list.append(node_id_map[dst_eid])
            etype_list.append(EDGE_TYPE_MAP.get(rtype, 0))

    edge_index = torch.tensor([src_list, dst_list], dtype=torch.long)
    edge_type  = torch.tensor(etype_list, dtype=torch.long)
    x_tensor   = torch.tensor(x, dtype=torch.float)

    data = Data(x=x_tensor, edge_index=edge_index)
    meta = {
        "node_id_map": node_id_map,
        "node_ids": node_ids,  # index -> name/ip
        "n_nodes": n,
        "n_edges": len(src_list),
        "edge_type": edge_type,
    }
    return data, meta


if __name__ == "__main__":
    from neo4j import GraphDatabase
    driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", "password"))
    data, meta = export_pyg(driver)
    print(f"节点数: {meta['n_nodes']}, 边数: {meta['n_edges']}")
    print(f"特征维度: {data.x.shape}")
    driver.close()
