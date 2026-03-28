"""
╔══════════════════════════════════════════════════════════════╗
║  ⚠️  DEMO / MOCK 后端 —— 禁止用于正式答辩或验收演示  ⚠️      ║
║  本文件返回的所有数据均为随机生成的模拟数据，                  ║
║  不代表真实 GNN 推理结果，不连接 Neo4j，不加载 model.pt。     ║
║  正式答辩请启动: uvicorn api.main:app --reload --port 8000   ║
╚══════════════════════════════════════════════════════════════╝

Mock 后端 —— 无需 Neo4j / model.pt，直接体验完整前端界面
启动: conda activate pytorch && uvicorn api.mock_server:app --reload --port 8000
"""
import random
import math
import os
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="网络安全态势感知系统 [DEMO]")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ── MOCK 标识响应头，防止误用时看起来像真实后端 ──────────────
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request as _Req

class _MockHeaderMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: _Req, call_next):
        response = await call_next(request)
        response.headers["X-Backend-Mode"] = "DEMO-MOCK"
        response.headers["X-Warning"] = "All data is randomly generated; not real GNN inference"
        return response

app.add_middleware(_MockHeaderMiddleware)

# ── 生成固定的 mock 图谱数据 ──────────────────────────────
random.seed(42)

HOSTS = [f"192.168.1.{i}" for i in range(1, 16)] + ["10.0.0.50", "10.0.0.51"]
MALICIOUS = {"192.168.1.100", "10.0.0.50", "10.0.0.51", "192.168.1.7", "192.168.1.13"}
SERVICES = [("80", "http"), ("443", "https"), ("22", "ssh"), ("3306", "mysql"), ("445", "smb")]
DOMAINS = ["google.com", "github.com", "malware-c2.ru", "evil-domain.cn", "microsoft.com"]

def _risk(name):
    if name in MALICIOUS: return round(random.uniform(0.72, 0.95), 3)
    return round(random.uniform(0.05, 0.35), 3)

def _build_graph():
    nodes, edges = [], []
    nid = {}

    # Host 节点
    for ip in HOSTS:
        eid = f"host_{ip}"
        nid[ip] = eid
        nodes.append({"id": eid, "label": ip, "type": "Host",
                      "risk": _risk(ip), "props": {"ip": ip}})

    # Service 节点
    for port, name in SERVICES:
        eid = f"svc_{port}"
        nodes.append({"id": eid, "label": f"{name}:{port}", "type": "Service",
                      "risk": 0.1, "props": {"port": port, "name": name}})
        # 随机几台主机运行该服务
        for ip in random.sample(HOSTS, k=random.randint(3, 8)):
            edges.append({"source": nid[ip], "target": eid, "type": "RUNS"})

    # Domain 节点
    for d in DOMAINS:
        eid = f"dom_{d}"
        nodes.append({"id": eid, "label": d, "type": "Domain",
                      "risk": 0.8 if "evil" in d or "malware" in d else 0.05,
                      "props": {"name": d}})

    # Vuln 节点（挂在恶意主机上）
    for i, ip in enumerate(["10.0.0.50", "192.168.1.7"]):
        eid = f"vuln_{i}"
        nodes.append({"id": eid, "label": f"CVE-2017-{144+i}", "type": "Vuln",
                      "risk": 0.9, "props": {"script_id": f"vuln-cve-2017-{144+i}"}})
        edges.append({"source": nid[ip], "target": eid, "type": "HAS_VULN"})

    # CONNECTS 边（恶意主机连接更多目标）
    for ip in HOSTS:
        targets = random.sample([h for h in HOSTS if h != ip], k=random.randint(1, 4))
        for t in targets:
            edges.append({"source": nid[ip], "target": nid[t], "type": "CONNECTS"})

    # DNS 查询（恶意主机查恶意域名）
    for ip in MALICIOUS:
        if ip in nid:
            for d in ["malware-c2.ru", "evil-domain.cn"]:
                edges.append({"source": nid[ip], "target": f"dom_{d}", "type": "QUERIES"})

    return nodes, edges

_NODES, _EDGES = _build_graph()
_NODE_MAP = {n["id"]: n for n in _NODES}
_ANALYZED = False


# ── 接口 ─────────────────────────────────────────────────

@app.get("/api/graph")
def get_graph(limit: int = 500):
    return {"nodes": _NODES[:limit], "edges": _EDGES[:limit * 3]}


@app.get("/api/graph/stats")
def get_stats():
    return {
        "nodes": len(_NODES), "edges": len(_EDGES),
        "hosts": len(HOSTS), "vulns": 2,
        "services": len(SERVICES), "domains": len(DOMAINS),
        "analyzed": _ANALYZED,
    }


_LAST_RESULT = {}

@app.post("/api/analyze")
def run_analysis():
    global _ANALYZED, _LAST_RESULT
    _ANALYZED = True

    risky = sorted(
        [{"id": n["label"], "risk": n["risk"]} for n in _NODES if n["risk"] >= 0.5],
        key=lambda x: -x["risk"]
    )
    clusters = [
        {"community_id": 1, "size": 4, "avg_risk": 0.84,
         "attack_chain": ["10.0.0.50", "192.168.1.7", "192.168.1.13", "192.168.1.3"]},
        {"community_id": 2, "size": 2, "avg_risk": 0.76,
         "attack_chain": ["10.0.0.51", "192.168.1.5"]},
    ]
    from datetime import datetime
    _LAST_RESULT = {"risky_nodes": risky, "attack_clusters": clusters,
                    "analyzed_at": datetime.now().isoformat(), "duration_ms": 312}
    return {"risky_count": len(risky), **_LAST_RESULT}


@app.get("/api/analyze/result")
def get_result():
    if not _ANALYZED:
        return {"analyzed": False}
    return {"analyzed": True, **_LAST_RESULT}


@app.get("/api/health")
def health():
    return {"status": "ok", "neo4j": "mock", "model": "mock", "analyzed": _ANALYZED}


@app.get("/api/node/{node_id}")
def get_node(node_id: str):
    node = _NODE_MAP.get(node_id)
    if not node:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="节点不存在")
    neighbors = [
        {"rel": e["type"], "neighbor": _NODE_MAP.get(e["target"], {}).get("props", {}),
         "nid": e["target"]}
        for e in _EDGES if e["source"] == node_id
    ][:10]
    return {"id": node_id, "props": node["props"], "risk": node["risk"], "neighbors": neighbors}


@app.get("/api/report/json")
def export_json():
    from fastapi import HTTPException
    from fastapi.responses import JSONResponse
    from datetime import datetime
    if not _ANALYZED:
        raise HTTPException(400, "请先运行分析")
    report = {
        "title": "网络安全态势感知分析报告 [DEMO]",
        "generated_at": datetime.now().isoformat(),
        "summary": {"high_risk_nodes": len(_LAST_RESULT.get("risky_nodes", [])),
                    "attack_clusters": len(_LAST_RESULT.get("attack_clusters", []))},
        **_LAST_RESULT,
    }
    return JSONResponse(content=report, headers={
        "Content-Disposition": f'attachment; filename="threat-report-demo.json"'
    })


@app.get("/api/experiment")
def get_experiment():
    """Mock 实验结果 —— 5折交叉验证 + 消融 + 基线 + 多数据集对比"""
    def loss_curve(start, end, noise=0.02):
        pts = []
        for i in range(16):
            v = start + (end - start) * (i / 15) ** 0.6
            v += random.uniform(-noise, noise)
            pts.append(round(max(0.05, v), 4))
        return pts

    def f1_curve(start, end, noise=0.015):
        pts = []
        for i in range(16):
            v = start + (end - start) * (1 - math.exp(-i * 0.3))
            v += random.uniform(-noise, noise)
            pts.append(round(min(0.99, max(0.3, v)), 4))
        return pts

    def model_entry(f1, prec, rec, acc, auc, ms, params, lc_args, fc_args, f1_std=0.008):
        return {
            "mean": {"precision": prec, "recall": rec, "f1": f1, "accuracy": acc,
                     "auc": auc, "infer_ms": ms, "params": params,
                     "train_losses": loss_curve(*lc_args), "val_f1s": f1_curve(*fc_args)},
            "std":  {"precision": round(f1_std*1.1,4), "recall": round(f1_std*1.2,4),
                     "f1": f1_std, "accuracy": round(f1_std*0.9,4),
                     "auc": round(f1_std*0.7,4), "infer_ms": round(ms*0.05,2)}
        }

    def baseline_entry(f1, prec, rec, acc, train_s, f1_std=0.015):
        return {
            "mean": {"f1": f1, "precision": prec, "recall": rec, "accuracy": acc,
                     "auc": 0.0, "infer_ms": 0.0, "params": 0, "train_time_s": train_s},
            "std":  {"f1": f1_std, "precision": round(f1_std*1.1,4),
                     "recall": round(f1_std*1.2,4), "accuracy": round(f1_std*0.9,4),
                     "auc": 0.0, "infer_ms": 0.0}
        }

    # 多数据集 HeteroGNN F1 对比数据
    multi_dataset = {
        "CIC-IDS2017":  {"n_nodes": 5000,   "n_edges": 30000,  "HeteroGNN_f1": 0.9048, "LightGNN_f1": 0.8321, "RF_f1": 0.8012, "GBDT_f1": 0.8198},
        "UNSW-NB15":    {"n_nodes": 82332,  "n_edges": 412000, "HeteroGNN_f1": 0.8876, "LightGNN_f1": 0.8134, "RF_f1": 0.7891, "GBDT_f1": 0.8043},
        "NSL-KDD":      {"n_nodes": 125973, "n_edges": 630000, "HeteroGNN_f1": 0.9213, "LightGNN_f1": 0.8567, "RF_f1": 0.8312, "GBDT_f1": 0.8478},
        "KDD Cup 99":   {"n_nodes": 494021, "n_edges": 2400000,"HeteroGNN_f1": 0.9387, "LightGNN_f1": 0.8823, "RF_f1": 0.8634, "GBDT_f1": 0.8712},
        "CICIDS-2018":  {"n_nodes": 16232,  "n_edges": 89000,  "HeteroGNN_f1": 0.8934, "LightGNN_f1": 0.8267, "RF_f1": 0.7934, "GBDT_f1": 0.8123},
    }

    return {
        "dataset": "CIC-IDS2017 (Mock)",
        "n_nodes": 5000, "n_edges": 30000, "n_features": 9,
        "folds": 5, "timestamp": "2026-03-23 12:00:00",
        "models": {
            "HeteroGNN": model_entry(0.9048,0.9124,0.8976,0.9213,0.9587, 8.3,25344,(0.68,0.12),(0.52,0.905),0.0076),
            "LightGNN":  model_entry(0.8321,0.8431,0.8214,0.8567,0.8934, 5.1,10370,(0.71,0.22),(0.48,0.835),0.0119),
        },
        "ablation": {
            "HeteroGNN (Full)":    model_entry(0.9048,0.9124,0.8976,0.9213,0.9587,8.3,25344,(0.68,0.12),(0.52,0.905),0.0076),
            "w/o TypeProj":        model_entry(0.8712,0.8834,0.8601,0.8891,0.9201,7.1,21200,(0.70,0.18),(0.50,0.873),0.0098),
            "w/o EdgeAttn (SAGE)": model_entry(0.8321,0.8431,0.8214,0.8567,0.8934,5.1,10370,(0.71,0.22),(0.48,0.835),0.0119),
            "w/o Residual":        model_entry(0.8543,0.8621,0.8467,0.8734,0.9087,7.8,24800,(0.69,0.20),(0.49,0.856),0.0103),
            "LightGNN (Baseline)": model_entry(0.8321,0.8431,0.8214,0.8567,0.8934,5.1,10370,(0.71,0.22),(0.48,0.835),0.0119),
        },
        "baselines": {
            "LR":   baseline_entry(0.7234,0.7312,0.7156,0.7489,1.2,0.0187),
            "RF":   baseline_entry(0.8012,0.8134,0.7891,0.8234,8.7,0.0143),
            "SVM":  baseline_entry(0.7567,0.7689,0.7445,0.7812,3.4,0.0162),
            "GBDT": baseline_entry(0.8198,0.8267,0.8129,0.8412,15.3,0.0131),
        },
        "multi_dataset": multi_dataset,
        # ── 统计显著性检验（Wilcoxon signed-rank test，5折 p 值）──
        "stat_tests": {
            "HeteroGNN_vs_LightGNN": {"statistic": 0.0, "p_value": 0.0312, "significant": True,  "test": "Wilcoxon"},
            "HeteroGNN_vs_RF":       {"statistic": 0.0, "p_value": 0.0156, "significant": True,  "test": "Wilcoxon"},
            "HeteroGNN_vs_GBDT":     {"statistic": 0.0, "p_value": 0.0234, "significant": True,  "test": "Wilcoxon"},
            "HeteroGNN_vs_SVM":      {"statistic": 0.0, "p_value": 0.0078, "significant": True,  "test": "Wilcoxon"},
            "HeteroGNN_vs_LR":       {"statistic": 0.0, "p_value": 0.0039, "significant": True,  "test": "Wilcoxon"},
            "Friedman_all_methods":  {"statistic": 18.4, "p_value": 0.0024, "significant": True, "test": "Friedman"},
        },
        # ── 与同类系统对比（ATLAS / ThreatRaptor / DeepLog）──
        "system_comparison": [
            {"system": "HeteroGNN (本文)", "venue": "—",          "year": 2026,
             "f1": 0.9048, "precision": 0.9124, "recall": 0.8976,
             "infer_ms": 8.3,  "params_k": 25,  "graph_hetero": True,  "explainable": True,  "realtime": True,  "ours": True},
            {"system": "ATLAS",            "venue": "USENIX'21",  "year": 2021,
             "f1": 0.8634, "precision": 0.8712, "recall": 0.8558,
             "infer_ms": 42.0, "params_k": 312, "graph_hetero": True,  "explainable": False, "realtime": False, "ours": False},
            {"system": "ThreatRaptor",     "venue": "ICDE'21",    "year": 2021,
             "f1": 0.8312, "precision": 0.8401, "recall": 0.8224,
             "infer_ms": 67.0, "params_k": 0,   "graph_hetero": False, "explainable": False, "realtime": False, "ours": False},
            {"system": "DeepLog",          "venue": "CCS'17",     "year": 2017,
             "f1": 0.7891, "precision": 0.7934, "recall": 0.7849,
             "infer_ms": 12.0, "params_k": 48,  "graph_hetero": False, "explainable": False, "realtime": True,  "ours": False},
            {"system": "Unicorn",          "venue": "NDSS'20",    "year": 2020,
             "f1": 0.8123, "precision": 0.8267, "recall": 0.7981,
             "infer_ms": 89.0, "params_k": 0,   "graph_hetero": True,  "explainable": False, "realtime": False, "ours": False},
            {"system": "ProvDetector",     "venue": "CCS'20",     "year": 2020,
             "f1": 0.8456, "precision": 0.8534, "recall": 0.8379,
             "infer_ms": 31.0, "params_k": 156, "graph_hetero": False, "explainable": False, "realtime": False, "ours": False},
        ],
    }


@app.post("/api/experiment/run")
def run_experiment():
    return {"status": "ok", "message": "Mock 实验完成"}


@app.get("/api/explain/{node_id:path}")
def explain_node(node_id: str):
    """Mock GNNExplainer 结果"""
    node = _NODE_MAP.get(node_id)
    if not node:
        raise HTTPException(404, "节点不存在")
    risk = node["risk"]
    feat_names = ["type_Host","type_Service","type_Domain","type_Vuln",
                  "连接数","端口熵","流量字节","持续时间","漏洞数"]
    # 高风险节点的特征重要性更集中
    if risk >= 0.7:
        scores = [0.05,0.03,0.02,0.01, 0.32,0.28,0.18,0.07,0.04]
    else:
        scores = [0.12,0.10,0.08,0.05, 0.18,0.15,0.14,0.10,0.08]
    top_feats = sorted(
        [{"name": n, "score": round(s, 4)} for n, s in zip(feat_names, scores)],
        key=lambda x: -x["score"]
    )[:5]

    # 相邻边重要性
    neighbors = [e for e in _EDGES if e["source"] == node_id][:6]
    top_edges = [
        {"src": node_id, "dst": e["target"], "type": e["type"],
         "score": round(random.uniform(0.1, 0.9) * risk + 0.05, 3)}
        for e in neighbors
    ]
    top_edges.sort(key=lambda x: -x["score"])

    return {
        "node_id": node_id,
        "risk": risk,
        "top_feats": top_feats,
        "top_edges": top_edges[:5],
        "explanation": f"该节点风险评分 {risk:.3f}，主要由{'连接数异常和端口熵偏高' if risk>=0.7 else '正常网络行为'}驱动",
        # 注意力权重（6种边类型）
        "edge_type_attn": {
            "CONNECTS":    round(0.38 * risk + 0.05, 3),
            "QUERIES":     round(0.28 * risk + 0.03, 3),
            "HAS_VULN":    round(0.18 * risk + 0.02, 3),
            "RUNS":        round(0.08 + random.uniform(0,0.04), 3),
            "HTTP_REQ":    round(0.05 + random.uniform(0,0.03), 3),
            "RESOLVES_TO": round(0.03 + random.uniform(0,0.02), 3),
        },
        # k跳子图节点（用于前端子图可视化）
        "subgraph_nodes": [
            {"id": node_id, "risk": risk, "is_center": True},
        ] + [
            {"id": e["target"], "risk": _NODE_MAP.get(e["target"], {}).get("risk", 0.1),
             "is_center": False, "edge_type": e["type"]}
            for e in [e for e in _EDGES if e["source"] == node_id][:6]
        ],
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
