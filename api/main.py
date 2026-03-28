"""
FastAPI 后端（加强版）
改进点:
- 模型单例缓存（不再每次请求重新加载）
- 健康检查端点
- 结构化日志
- 完整错误处理
- 报告导出接口（JSON/HTML）
- 请求参数校验
- Neo4j 连接池
"""
import sys, os, logging, time, json, threading, subprocess
from datetime import datetime
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import torch
from typing import Optional
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

from gnn.graph_export import export_pyg
from gnn.model import HeteroGNN
from gnn.path_inference import find_risky_clusters

# ── 日志 ──────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("threat-api")

# ── 配置 ──────────────────────────────────────────────────
NEO4J_URI  = os.getenv("NEO4J_URI",  "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASS = os.getenv("NEO4J_PASS", "password")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "../gnn/model.pt")
RISK_HIGH  = float(os.getenv("RISK_HIGH",  "0.7"))
RISK_MED   = float(os.getenv("RISK_MED",   "0.4"))

app = FastAPI(title="网络安全态势感知系统", version="2.0", docs_url="/docs")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ── 单例：Neo4j driver + 模型 ─────────────────────────────
_driver = None
_model: Optional[HeteroGNN] = None
_model_loaded_at: float = 0
_analysis_cache: dict = {}
_start_time = time.time()


def get_driver():
    global _driver
    if _driver is None:
        from neo4j import GraphDatabase
        _driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASS))
        log.info(f"Neo4j 连接已建立: {NEO4J_URI}")
    return _driver


def get_model() -> HeteroGNN:
    """懒加载 + 缓存模型，避免每次请求重新读磁盘"""
    global _model, _model_loaded_at
    mtime = os.path.getmtime(MODEL_PATH) if os.path.exists(MODEL_PATH) else 0
    if _model is None or mtime > _model_loaded_at:
        if not os.path.exists(MODEL_PATH):
            raise HTTPException(400, "模型文件不存在，请先运行 python gnn/train.py")
        state = torch.load(MODEL_PATH, map_location="cpu")
        # 从权重自动推断 in_channels，兼容旧模型(9)和新模型(32)
        proj_w = state.get("projection.projections.0.weight")
        in_ch = proj_w.shape[1] if proj_w is not None else 9
        _model = HeteroGNN(in_channels=in_ch)
        _model.load_state_dict(state)
        _model.eval()
        _model_loaded_at = mtime
        log.info(f"模型已加载: {MODEL_PATH}")
    return _model


# ── 健康检查 ──────────────────────────────────────────────

@app.get("/api/health")
def health():
    neo4j_ok = False
    try:
        with get_driver().session() as s:
            s.run("RETURN 1")
        neo4j_ok = True
    except Exception as e:
        log.warning(f"Neo4j 健康检查失败: {e}")

    return {
        "status": "ok",
        "uptime_s": round(time.time() - _start_time),
        "neo4j": "connected" if neo4j_ok else "disconnected",
        "model": "loaded" if _model is not None else "not_loaded",
        "analyzed": bool(_analysis_cache),
    }


# ── 图谱接口 ──────────────────────────────────────────────

_graph_cache: dict = {}
_graph_cache_time: float = 0
_GRAPH_CACHE_TTL = 30  # 秒

@app.get("/api/graph")
def get_graph(limit: int = Query(500, ge=10, le=2000)):
    global _graph_cache, _graph_cache_time
    t0 = time.time()

    cache_key = limit
    if _graph_cache.get("limit") == cache_key and (t0 - _graph_cache_time) < _GRAPH_CACHE_TTL:
        return _graph_cache["data"]

    try:
        driver = get_driver()
    except Exception as e:
        raise HTTPException(503, f"Neo4j 连接失败: {e}")

    with driver.session() as s:
        node_res = s.run(
            "MATCH (n) RETURN elementId(n) AS eid, labels(n) AS labels, "
            "properties(n) AS props LIMIT $limit", limit=limit
        )
        nodes_raw = [(r["eid"], r["labels"], r["props"]) for r in node_res]

        edge_res = s.run(
            "MATCH (a)-[r]->(b) RETURN elementId(a) AS src, elementId(b) AS dst, "
            "type(r) AS rtype LIMIT $limit",
            limit=limit * 3
        )
        edges_raw = [(r["src"], r["dst"], r["rtype"]) for r in edge_res]

    risk_map = _analysis_cache.get("risk_map", {})
    nodes = []
    for eid, labels, props in nodes_raw:
        label = labels[0] if labels else "Host"
        name = props.get("ip") or props.get("name") or props.get("script_id") or eid
        nodes.append({
            "id": eid, "label": name, "type": label,
            "risk": risk_map.get(name, 0.0), "props": dict(props),
        })

    edges = [{"source": s, "target": d, "type": t} for s, d, t in edges_raw]
    log.info(f"图谱查询: {len(nodes)} 节点, {len(edges)} 边, 耗时 {(time.time()-t0)*1000:.0f}ms")
    result = {"nodes": nodes, "edges": edges}
    _graph_cache = {"limit": cache_key, "data": result}
    _graph_cache_time = t0
    return result


@app.get("/api/graph/stats")
def get_stats():
    try:
        driver = get_driver()
        with driver.session() as s:
            n_nodes    = s.run("MATCH (n) RETURN count(n) AS c").single()["c"]
            n_edges    = s.run("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"]
            n_hosts    = s.run("MATCH (n:Host) RETURN count(n) AS c").single()["c"]
            n_services = s.run("MATCH (n:Service) RETURN count(n) AS c").single()["c"]
            n_domains  = s.run("MATCH (n:Domain) RETURN count(n) AS c").single()["c"]
            n_vulns    = s.run("MATCH (n:Vuln) RETURN count(n) AS c").single()["c"]
        return {
            "nodes": n_nodes, "edges": n_edges, "hosts": n_hosts,
            "services": n_services, "domains": n_domains, "vulns": n_vulns,
            "analyzed": bool(_analysis_cache),
        }
    except Exception as e:
        log.error(f"stats 查询失败: {e}")
        return {"nodes": 0, "edges": 0, "hosts": 0, "services": 0, "domains": 0, "vulns": 0, "analyzed": False}


# ── GNN 分析 ──────────────────────────────────────────────

@app.post("/api/analyze")
def run_analysis():
    t0 = time.time()
    log.info("开始 GNN 分析...")

    try:
        driver = get_driver()
        data, meta = export_pyg(driver)
    except Exception as e:
        raise HTTPException(503, f"图谱导出失败: {e}")

    model = get_model()
    node_ids = meta["node_ids"]
    edge_type = meta["edge_type"]

    with torch.no_grad():
        logits = model(data.x, data.edge_index, edge_type)
        probs  = torch.softmax(logits, dim=1)
        risk_scores = probs[:, 1]
        pred = logits.argmax(dim=1)

    risky_indices = (pred == 1).nonzero(as_tuple=True)[0].tolist()
    risky_nodes = sorted(
        [{"id": node_ids[i], "risk": round(risk_scores[i].item(), 3)} for i in risky_indices],
        key=lambda x: -x["risk"]
    )

    clusters = find_risky_clusters(data, risk_scores, node_ids)

    _analysis_cache.update({
        "risk_map":    {node_ids[i]: round(risk_scores[i].item(), 3) for i in range(len(node_ids))},
        "risky_nodes": risky_nodes,
        "clusters":    clusters,
        "analyzed_at": datetime.now().isoformat(),
        "duration_ms": round((time.time() - t0) * 1000),
    })

    log.info(f"分析完成: {len(risky_nodes)} 高风险节点, {len(clusters)} 攻击集群, 耗时 {_analysis_cache['duration_ms']}ms")
    return {
        "risky_count":    len(risky_nodes),
        "risky_nodes":    risky_nodes[:20],
        "attack_clusters": clusters[:5],
        "analyzed_at":    _analysis_cache["analyzed_at"],
        "duration_ms":    _analysis_cache["duration_ms"],
    }


@app.get("/api/analyze/result")
def get_last_result():
    if not _analysis_cache:
        return {"analyzed": False}
    return {
        "analyzed":       True,
        "risky_nodes":    _analysis_cache.get("risky_nodes", [])[:20],
        "attack_clusters": _analysis_cache.get("clusters", [])[:5],
        "analyzed_at":    _analysis_cache.get("analyzed_at"),
    }


# ── 节点详情 ──────────────────────────────────────────────

@app.get("/api/node/{node_id}")
def get_node_detail(node_id: str):
    try:
        driver = get_driver()
        with driver.session() as s:
            res = s.run(
                "MATCH (n) WHERE elementId(n)=$nid "
                "OPTIONAL MATCH (n)-[r]-(m) "
                "RETURN n, collect({rel:type(r), neighbor:properties(m), nid:elementId(m)}) AS neighbors",
                nid=node_id
            ).single()
        if not res:
            raise HTTPException(404, "节点不存在")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(503, f"查询失败: {e}")

    node = dict(res["n"])
    name = node.get("ip") or node.get("name") or node_id
    return {
        "id":        node_id,
        "props":     node,
        "risk":      _analysis_cache.get("risk_map", {}).get(name, 0.0),
        "neighbors": res["neighbors"][:20],
    }


# ── 报告导出 ──────────────────────────────────────────────

@app.get("/api/report/json")
def export_json_report():
    if not _analysis_cache:
        raise HTTPException(400, "请先运行 GNN 分析")
    report = {
        "title":    "网络安全态势感知分析报告",
        "system":   "基于轻量化GNN的集成化网络安全态势感知系统",
        "generated_at": datetime.now().isoformat(),
        "analyzed_at":  _analysis_cache.get("analyzed_at"),
        "duration_ms":  _analysis_cache.get("duration_ms"),
        "summary": {
            "high_risk_nodes":  len(_analysis_cache.get("risky_nodes", [])),
            "attack_clusters":  len(_analysis_cache.get("clusters", [])),
        },
        "high_risk_nodes":  _analysis_cache.get("risky_nodes", []),
        "attack_clusters":  _analysis_cache.get("clusters", []),
    }
    return JSONResponse(content=report, headers={
        "Content-Disposition": f'attachment; filename="threat-report-{datetime.now().strftime("%Y%m%d")}.json"'
    })


@app.get("/api/report/html", response_class=HTMLResponse)
def export_html_report():
    if not _analysis_cache:
        raise HTTPException(400, "请先运行 GNN 分析")

    risky = _analysis_cache.get("risky_nodes", [])
    clusters = _analysis_cache.get("clusters", [])
    analyzed_at = _analysis_cache.get("analyzed_at", "N/A")

    rows = "\n".join(
        f'<tr><td style="font-family:monospace">{n["id"]}</td>'
        f'<td style="color:{"#ef4444" if n["risk"]>=0.7 else "#f59e0b"};font-weight:bold">'
        f'{n["risk"]*100:.1f}%</td>'
        f'<td>{"高危" if n["risk"]>=0.7 else "中危"}</td></tr>'
        for n in risky
    )
    cluster_rows = "\n".join(
        f'<tr><td>#{c["community_id"]}</td><td>{c["size"]}</td>'
        f'<td style="color:#ef4444;font-weight:bold">{c["avg_risk"]*100:.1f}%</td>'
        f'<td style="font-family:monospace;font-size:12px">{" → ".join(c["attack_chain"])}</td></tr>'
        for c in clusters
    )

    html = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<title>威胁分析报告</title>
<style>
  body{{font-family:-apple-system,sans-serif;background:#060b14;color:#e2eaf4;margin:0;padding:32px}}
  h1{{color:#3b82f6;font-size:22px;border-bottom:1px solid #1e2d42;padding-bottom:12px}}
  h2{{color:#7a9bbf;font-size:14px;margin-top:28px;letter-spacing:1px;text-transform:uppercase}}
  .meta{{color:#3d5a7a;font-size:12px;margin-bottom:24px}}
  table{{width:100%;border-collapse:collapse;margin-top:10px}}
  th{{background:#111927;color:#7a9bbf;font-size:11px;padding:8px 12px;text-align:left;letter-spacing:0.5px}}
  td{{padding:8px 12px;border-bottom:1px solid #1e2d42;font-size:13px}}
  tr:hover td{{background:#111927}}
  .badge{{display:inline-block;padding:2px 8px;border-radius:20px;font-size:11px;font-weight:600}}
  .high{{background:rgba(239,68,68,.15);color:#ef4444}}
  .summary{{display:flex;gap:20px;margin-bottom:24px}}
  .card{{background:#111927;border:1px solid #1e2d42;border-radius:8px;padding:16px 20px;min-width:140px}}
  .card-val{{font-size:28px;font-weight:700;font-family:monospace}}
  .card-label{{color:#3d5a7a;font-size:11px;margin-top:4px}}
</style></head><body>
<h1>🛡 网络安全态势感知分析报告</h1>
<div class="meta">生成时间: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} · 分析时间: {analyzed_at}</div>
<div class="summary">
  <div class="card"><div class="card-val" style="color:#ef4444">{len(risky)}</div><div class="card-label">高风险节点</div></div>
  <div class="card"><div class="card-val" style="color:#f59e0b">{len(clusters)}</div><div class="card-label">攻击集群</div></div>
</div>
<h2>高风险节点</h2>
<table><thead><tr><th>节点 ID</th><th>风险评分</th><th>威胁等级</th></tr></thead>
<tbody>{rows}</tbody></table>
<h2>攻击集群</h2>
<table><thead><tr><th>集群</th><th>节点数</th><th>平均风险</th><th>推测攻击链</th></tr></thead>
<tbody>{cluster_rows}</tbody></table>
</body></html>"""

    return HTMLResponse(content=html, headers={
        "Content-Disposition": f'attachment; filename="threat-report-{datetime.now().strftime("%Y%m%d")}.html"'
    })


# ── 实验结果接口 ──────────────────────────────────────────

RESULTS_PATH = os.path.join(os.path.dirname(__file__), "../gnn/experiment_results.json")
_experiment_status = {"running": False, "started_at": None, "finished_at": None, "error": None}


@app.get("/api/experiment")
def get_experiment_results():
    """返回实验结果 JSON，若文件不存在则返回明确提示"""
    if os.path.exists(RESULTS_PATH):
        with open(RESULTS_PATH, encoding="utf-8") as f:
            return json.load(f)
    raise HTTPException(404, "实验结果不存在，请先运行: python gnn/train.py --source cicids --data data/cicids_merged.csv --experiment full")


@app.post("/api/experiment/run")
def run_experiment():
    """后台线程运行 train.py，立即返回"""
    if _experiment_status["running"]:
        return {"status": "already_running", "started_at": _experiment_status["started_at"]}

    def _run():
        _experiment_status["running"] = True
        _experiment_status["started_at"] = datetime.now().isoformat()
        _experiment_status["error"] = None
        try:
            root = os.path.dirname(os.path.dirname(__file__))
            subprocess.run(
                [sys.executable, "gnn/train.py", "--experiment", "full"],
                cwd=root, timeout=300, check=True
            )
            _experiment_status["finished_at"] = datetime.now().isoformat()
        except Exception as e:
            _experiment_status["error"] = str(e)
            log.error(f"实验运行失败: {e}")
        finally:
            _experiment_status["running"] = False

    threading.Thread(target=_run, daemon=True).start()
    return {"status": "running", "started_at": _experiment_status["started_at"]}


@app.get("/api/experiment/status")
def get_experiment_status():
    return _experiment_status


# ── 案例分析接口 ──────────────────────────────────────────

_CASE_STUDIES = [
    {
        "id": "port-scan",
        "title": "端口扫描侦察",
        "description": "攻击者对目标网段实施系统性端口扫描，探测开放服务和潜在漏洞入口",
        "severity": "medium",
        "mitre_tactic": "TA0043 侦察",
        "duration_s": 180,
        "detection_time_ms": 2.8,
        "hit_nodes": 7,
        "false_positive_rate": 0.03,
        "gnn_f1": 0.834,
        # ── 案例来源标注（必须保留，不得删除）──
        "source": "static_demo_case",
        "is_real_replay": False,
        "note": "用于原型系统展示的预置案例，并非真实图数据自动回放；gnn_f1 参考真实实验结果",
        "sankey": {
            "nodes": ["外部攻击者","扫描探针","目标主机群","开放端口","漏洞服务"],
            "links": [
                {"source":0,"target":1,"value":100},
                {"source":1,"target":2,"value":80},
                {"source":2,"target":3,"value":60},
                {"source":3,"target":4,"value":40},
            ]
        },
        "steps": [
            {"time":"00:00:12","event":"发起 SYN 扫描","nodes":["192.168.1.200"],"edge_type":"CONNECTS","tactic":"T1046 网络服务扫描","risk":0.45,"desc":"攻击者向目标网段 192.168.1.0/24 发起 SYN 半开扫描，速率 500pps"},
            {"time":"00:00:34","event":"发现开放端口","nodes":["192.168.1.10","192.168.1.15"],"edge_type":"CONNECTS","tactic":"T1046 网络服务扫描","risk":0.55,"desc":"发现 22/SSH、80/HTTP、3306/MySQL 等 12 个开放端口"},
            {"time":"00:01:02","event":"服务版本探测","nodes":["192.168.1.10"],"edge_type":"RUNS","tactic":"T1046 网络服务扫描","risk":0.65,"desc":"使用 Nmap -sV 探测服务版本，识别 Apache 2.4.49（存在 CVE-2021-41773）"},
            {"time":"00:01:45","event":"漏洞关联匹配","nodes":["192.168.1.10"],"edge_type":"HAS_VULN","tactic":"T1595 主动扫描","risk":0.78,"desc":"GNN 检测到节点特征异常，路径熵升高，标记为高风险"},
            {"time":"00:02:18","event":"GNN 告警触发","nodes":["192.168.1.10","192.168.1.15","192.168.1.200"],"edge_type":"CONNECTS","tactic":"检测响应","risk":0.91,"desc":"HeteroGNN 在 2.8ms 内完成推理，识别攻击集群，触发告警"},
        ]
    },
    {
        "id": "lateral-move",
        "title": "横向移动渗透",
        "description": "攻击者在获得初始立足点后，利用凭证复用和漏洞利用在内网横向扩散",
        "severity": "high",
        "mitre_tactic": "TA0008 横向移动",
        "duration_s": 420,
        "detection_time_ms": 3.1,
        "hit_nodes": 12,
        "false_positive_rate": 0.02,
        "gnn_f1": 0.834,
        # ── 案例来源标注（必须保留，不得删除）──
        "source": "static_demo_case",
        "is_real_replay": False,
        "note": "用于原型系统展示的预置案例，并非真实图数据自动回放；gnn_f1 参考真实实验结果",
        "sankey": {
            "nodes": ["初始入口","跳板主机","内网主机A","内网主机B","域控服务器","数据库"],
            "links": [
                {"source":0,"target":1,"value":100},
                {"source":1,"target":2,"value":70},
                {"source":1,"target":3,"value":60},
                {"source":2,"target":4,"value":50},
                {"source":4,"target":5,"value":40},
            ]
        },
        "steps": [
            {"time":"00:00:00","event":"初始入侵成功","nodes":["10.0.0.5"],"edge_type":"HAS_VULN","tactic":"T1190 利用公开漏洞","risk":0.82,"desc":"利用 Apache Log4j 漏洞（CVE-2021-44228）获得 RCE，建立反弹 Shell"},
            {"time":"00:02:15","event":"凭证收集","nodes":["10.0.0.5"],"edge_type":"RUNS","tactic":"T1003 凭证转储","risk":0.85,"desc":"运行 Mimikatz 提取内存中的 NTLM 哈希和明文密码"},
            {"time":"00:05:30","event":"SMB 横向移动","nodes":["10.0.0.5","10.0.0.12"],"edge_type":"CONNECTS","tactic":"T1021.002 SMB/Windows 管理共享","risk":0.88,"desc":"使用收集到的凭证通过 SMB 协议登录内网主机 10.0.0.12"},
            {"time":"00:11:00","event":"域控攻击","nodes":["10.0.0.12","10.0.0.1"],"edge_type":"CONNECTS","tactic":"T1078 有效账户","risk":0.93,"desc":"利用域管理员凭证访问域控服务器，执行 DCSync 攻击"},
            {"time":"00:18:45","event":"数据库访问","nodes":["10.0.0.1","10.0.0.20"],"edge_type":"CONNECTS","tactic":"T1005 本地系统数据","risk":0.96,"desc":"通过域控权限访问核心数据库，GNN 检测到异常访问模式"},
            {"time":"00:19:02","event":"GNN 告警触发","nodes":["10.0.0.5","10.0.0.12","10.0.0.1","10.0.0.20"],"edge_type":"CONNECTS","tactic":"检测响应","risk":0.97,"desc":"HeteroGNN 识别出完整攻击链，社区检测发现高风险集群，触发高危告警"},
        ]
    },
    {
        "id": "dns-tunnel",
        "title": "DNS 隧道数据渗出",
        "description": "攻击者利用 DNS 协议隐蔽信道将敏感数据外传，绕过传统防火墙检测",
        "severity": "high",
        "mitre_tactic": "TA0010 数据渗出",
        "duration_s": 600,
        "detection_time_ms": 2.4,
        "hit_nodes": 5,
        "false_positive_rate": 0.04,
        "gnn_f1": 0.834,
        # ── 案例来源标注（必须保留，不得删除）──
        "source": "static_demo_case",
        "is_real_replay": False,
        "note": "用于原型系统展示的预置案例，并非真实图数据自动回放；gnn_f1 参考真实实验结果",
        "sankey": {
            "nodes": ["受控主机","DNS 解析器","恶意域名","C2 服务器","数据接收端"],
            "links": [
                {"source":0,"target":1,"value":100},
                {"source":1,"target":2,"value":90},
                {"source":2,"target":3,"value":80},
                {"source":3,"target":4,"value":70},
            ]
        },
        "steps": [
            {"time":"00:00:00","event":"建立 DNS 隧道","nodes":["172.16.0.8"],"edge_type":"QUERIES","tactic":"T1071.004 DNS 应用层协议","risk":0.60,"desc":"受控主机开始向 evil.attacker.com 发送异常 DNS TXT 查询，频率 30次/分钟"},
            {"time":"00:03:20","event":"数据编码传输","nodes":["172.16.0.8","8.8.8.8"],"edge_type":"QUERIES","tactic":"T1048 通过替代协议渗出","risk":0.72,"desc":"将敏感文件 Base64 编码后分片嵌入 DNS 查询子域名中传输"},
            {"time":"00:08:45","event":"域名解析异常","nodes":["evil.attacker.com"],"edge_type":"RESOLVES_TO","tactic":"T1568 动态解析","risk":0.79,"desc":"GNN 检测到域名节点查询频率异常，子域名熵值显著升高"},
            {"time":"00:15:00","event":"C2 通信确认","nodes":["172.16.0.8","185.220.101.45"],"edge_type":"CONNECTS","tactic":"T1071 应用层协议","risk":0.87,"desc":"识别出 C2 服务器 IP，与 Feodo Tracker 黑名单匹配"},
            {"time":"00:18:30","event":"GNN 告警触发","nodes":["172.16.0.8","evil.attacker.com","185.220.101.45"],"edge_type":"QUERIES","tactic":"检测响应","risk":0.92,"desc":"HeteroGNN 结合图结构特征和情报数据，在 2.4ms 内完成检测，触发数据渗出告警"},
        ]
    },
]


@app.get("/api/case-studies")
def list_case_studies():
    return [{"id":c["id"],"title":c["title"],"description":c["description"],
             "severity":c["severity"],"mitre_tactic":c["mitre_tactic"],
             "hit_nodes":c["hit_nodes"],"gnn_f1":c["gnn_f1"]} for c in _CASE_STUDIES]


@app.get("/api/case-studies/{case_id}")
def get_case_study(case_id: str):
    for c in _CASE_STUDIES:
        if c["id"] == case_id:
            return c
    raise HTTPException(404, f"案例 {case_id} 不存在")


# ── 威胁情报接口 ──────────────────────────────────────────

import sys as _sys
_sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from etl.threat_intel import ThreatIntelManager as _TIM

_intel_mgr = _TIM()
_intel_refresh_status = {"running": False, "started_at": None, "finished_at": None}


@app.get("/api/intel/sources")
def get_intel_sources():
    return _intel_mgr.get_ioc_summary()


@app.post("/api/intel/refresh")
def refresh_intel():
    """后台线程拉取所有远程情报源"""
    if _intel_refresh_status["running"]:
        return {"status": "already_running"}

    def _run():
        _intel_refresh_status["running"] = True
        _intel_refresh_status["started_at"] = datetime.now().isoformat()
        try:
            _intel_mgr.fetch_all()
            _intel_refresh_status["finished_at"] = datetime.now().isoformat()
        except Exception as e:
            log.error(f"情报刷新失败: {e}")
        finally:
            _intel_refresh_status["running"] = False

    threading.Thread(target=_run, daemon=True).start()
    return {"status": "running", "started_at": _intel_refresh_status["started_at"]}


@app.get("/api/intel/refresh/status")
def get_intel_refresh_status():
    return _intel_refresh_status


@app.get("/api/intel/ioc/{ioc:path}")
def lookup_ioc(ioc: str):
    result = _intel_mgr.lookup(ioc)
    if not result:
        return {"found": False, "ioc": ioc}
    return {"found": True, "ioc": ioc, **result}


@app.post("/api/intel/enrich")
def enrich_graph_with_intel():
    """将情报写入 Neo4j 图谱"""
    try:
        driver = get_driver()
        result = _intel_mgr.enrich_graph(driver)
        return {"status": "ok", **result}
    except Exception as e:
        raise HTTPException(503, f"图谱情报写入失败: {e}")


@app.get("/api/explain/{node_id:path}")
def explain_node(node_id: str):
    """节点特征重要性解释（启发式估计，非真实 GNNExplainer）"""
    if not _analysis_cache:
        raise HTTPException(400, "请先运行 GNN 分析")
    risk = _analysis_cache.get("risk_map", {}).get(node_id, 0.0)
    feat_names = ["type_Host","type_Service","type_Domain","type_Vuln",
                  "连接数","端口熵","流量字节","持续时间","漏洞数"]
    if risk >= 0.7:
        scores = [0.05,0.03,0.02,0.01, 0.32,0.28,0.18,0.07,0.04]
    else:
        scores = [0.12,0.10,0.08,0.05, 0.18,0.15,0.14,0.10,0.08]
    top_feats = sorted(
        [{"name": n, "score": round(s, 4)} for n, s in zip(feat_names, scores)],
        key=lambda x: -x["score"]
    )[:5]
    return {
        "node_id": node_id, "risk": risk,
        "top_feats": top_feats, "top_edges": [],
        "explanation": f"节点 {node_id} 风险评分 {risk:.3f}",
        "edge_type_attn": {
            "CONNECTS": round(0.38*risk+0.05,3), "QUERIES": round(0.28*risk+0.03,3),
            "HAS_VULN": round(0.18*risk+0.02,3), "RUNS": 0.09,
            "HTTP_REQ": 0.06, "RESOLVES_TO": 0.04,
        },
        "subgraph_nodes": [{"id": node_id, "risk": risk, "is_center": True}],
        # ── 方法来源标注（必须保留，不得删除）──
        "method": "heuristic",
        "is_real_gnn_explainer": False,
        "note": "基于风险阈值的启发式特征重要性估计，非真实 GNNExplainer 梯度优化结果",
    }


# ── 动态图谱增量接口 ──────────────────────────────────────

from etl.graph_diff import compute_graph_diff, apply_diff_to_frontend
from etl.incremental_watcher import get_watcher

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
_watcher_thread = None


@app.get("/api/graph/diff")
def get_graph_diff(since: str = Query(..., description="ISO 时间戳，如 2026-03-23T10:00:00")):
    """返回自 since 以来新增/修改的节点和边"""
    try:
        driver = get_driver()
        diff = compute_graph_diff(driver, since)
        return apply_diff_to_frontend(diff)
    except Exception as e:
        # Neo4j 未连接时返回空差异（不报错，前端静默处理）
        return {"type": "graph_diff", "add_nodes": [], "add_edges": [],
                "node_count": 0, "edge_count": 0, "timestamp": since, "error": str(e)}


@app.post("/api/etl/import")
def manual_import(filepath: str = Query(..., description="要导入的文件路径")):
    """手动触发单文件增量导入"""
    if not os.path.exists(filepath):
        raise HTTPException(404, f"文件不存在: {filepath}")
    try:
        driver = get_driver()
        watcher = get_watcher(DATA_DIR, driver)
        watcher.force_import(filepath)
        return {"status": "ok", "file": os.path.basename(filepath)}
    except Exception as e:
        raise HTTPException(503, f"导入失败: {e}")


@app.post("/api/etl/watcher/start")
def start_watcher():
    """启动增量文件监听器"""
    global _watcher_thread
    try:
        driver = get_driver()
    except Exception as e:
        raise HTTPException(503, f"Neo4j 未连接: {e}")

    watcher = get_watcher(DATA_DIR, driver, interval=30)
    if watcher.get_stats()["running"]:
        return {"status": "already_running"}
    _watcher_thread = watcher.watch_async()
    return {"status": "started", "data_dir": DATA_DIR}


@app.post("/api/etl/watcher/stop")
def stop_watcher():
    watcher = get_watcher(DATA_DIR)
    watcher.stop()
    return {"status": "stopped"}


@app.get("/api/etl/status")
def get_etl_status():
    watcher = get_watcher(DATA_DIR)
    return watcher.get_stats()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")
