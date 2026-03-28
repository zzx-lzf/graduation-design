import argparse
import json
import os
import time

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from torch_geometric.data import Data

from model import HeteroGNN, LightGNN

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pt")
RESULTS_PATH = os.path.join(os.path.dirname(__file__), "experiment_results.json")


def _build_safe_splits(y: np.ndarray, folds: int, seed: int = 42):
    cls, cnt = np.unique(y, return_counts=True)
    if len(cls) < 2:
        return [], 0, "Only one class in labels; skip evaluation."
    m = int(cnt.min())
    n = len(y)
    if m >= 2:
        k = min(int(folds), m)
        skf = StratifiedKFold(n_splits=k, shuffle=True, random_state=seed)
        note = None if k == folds else f"Minority count={m}, folds reduced to {k}."
        return list(skf.split(np.zeros(n), y)), k, note
    minority = cls[np.argmin(cnt)]
    maj = np.where(y != minority)[0]
    rng = np.random.RandomState(seed)
    rng.shuffle(maj)
    n_test = min(len(maj), max(1, int(round(0.2 * n))))
    te = np.sort(maj[:n_test])
    tr = np.setdiff1d(np.arange(n), te, assume_unique=False)
    return [(tr, te)], 1, "Minority count=1; use single holdout split."


def _focal_loss(logits: torch.Tensor, target: torch.Tensor, alpha: torch.Tensor, gamma: float = 2.0):
    ce = F.cross_entropy(logits, target, reduction="none")
    pt = torch.exp(-ce)
    return (alpha[target] * ((1.0 - pt) ** gamma) * ce).mean()


def _sample_train_indices(train_idx: torch.Tensor, labels: torch.Tensor, probs_pos: torch.Tensor,
                          neg_ratio: int = 4, hard_ratio: float = 0.6):
    y = labels[train_idx]
    pos = train_idx[y == 1]
    neg = train_idx[y == 0]
    if pos.numel() == 0 or neg.numel() == 0:
        return train_idx
    want_neg = min(neg.numel(), max(pos.numel(), neg_ratio * pos.numel()))
    hard_k = min(want_neg, int(round(want_neg * hard_ratio)))
    rand_k = max(0, want_neg - hard_k)
    hard = neg[torch.topk(probs_pos[neg], k=hard_k, largest=True).indices] if hard_k > 0 else neg[:0]
    if rand_k > 0:
        hard_set = set(hard.detach().cpu().tolist())
        pool = [int(i) for i in neg.detach().cpu().tolist() if int(i) not in hard_set]
        if len(pool) <= rand_k:
            rand = torch.tensor(pool, dtype=torch.long, device=train_idx.device) if pool else neg[:0]
        else:
            rand = torch.tensor(np.random.choice(pool, size=rand_k, replace=False), dtype=torch.long, device=train_idx.device)
    else:
        rand = neg[:0]
    b = torch.cat([pos, hard, rand], dim=0)
    return b[torch.randperm(b.numel(), device=b.device)]


def knn_graph(x: torch.Tensor, k: int):
    d = torch.cdist(x, x)
    d.fill_diagonal_(float("inf"))
    nn = d.topk(k, largest=False).indices
    src = torch.arange(len(x), device=x.device).unsqueeze(1).expand_as(nn).reshape(-1)
    dst = nn.reshape(-1)
    return torch.stack([src, dst], dim=0)


def make_random_data(n=800, feat=9, seed=42):
    torch.manual_seed(seed)
    np.random.seed(seed)
    x = torch.randn(n, feat)
    x[:, :4] = 0.0
    for i in range(n):
        x[i, i % 4] = 1.0
    edge_index = torch.randint(0, n, (2, n * 4))
    edge_type = torch.randint(0, 6, (n * 4,))
    labels = torch.randint(0, 2, (n,))
    labels[: int(n * 0.2)] = 1
    return Data(x=x, edge_index=edge_index), edge_type, labels


def _prep_tabular(df, y):
    from sklearn.decomposition import PCA
    x = df.select_dtypes(include=[np.number]).replace([np.inf, -np.inf], np.nan).fillna(0).values
    # 标准化
    x = np.nan_to_num((x - x.mean(0)) / (x.std(0) + 1e-8))
    # 采样
    if len(x) > 8000:
        rng = np.random.RandomState(42)
        # 分层采样保持类别比例
        pos_idx = np.where(y == 1)[0]; neg_idx = np.where(y == 0)[0]
        n_pos = min(len(pos_idx), 4000); n_neg = min(len(neg_idx), 4000)
        sel = np.concatenate([
            rng.choice(pos_idx, n_pos, replace=False),
            rng.choice(neg_idx, n_neg, replace=False)
        ])
        x, y = x[sel], y[sel]
    # PCA降维到32维，保留主要信息
    n_comp = min(32, x.shape[1], x.shape[0] - 1)
    if n_comp < x.shape[1]:
        pca = PCA(n_components=n_comp, random_state=42)
        x = pca.fit_transform(x)
    x = torch.tensor(x, dtype=torch.float)
    # 构建语义KNN图（k=10，基于特征相似度）
    ei = knn_graph(x, 10)
    # 边类型：根据节点特征相似度分桶（0=高相似，1=中相似，2=低相似）
    src, dst = ei
    sim = F.cosine_similarity(x[src], x[dst], dim=1)
    et = torch.zeros(ei.size(1), dtype=torch.long)
    et[sim > 0.8] = 0; et[(sim > 0.5) & (sim <= 0.8)] = 1; et[sim <= 0.5] = 2
    return Data(x=x, edge_index=ei), et, torch.tensor(y, dtype=torch.long)


def load_from_cicids(path: str):
    import pandas as pd
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()
    if "label" in df.columns:
        y = df["label"].astype(int).values
        feat = df.drop(columns=["label"])
    else:
        lc = "Label" if "Label" in df.columns else " Label"
        y = (df[lc].astype(str).str.strip() != "BENIGN").astype(int).values
        feat = df.drop(columns=[lc])
    return _prep_tabular(feat, y)


def load_from_unsw(path: str):
    import pandas as pd
    with open(path, encoding="utf-8", errors="replace") as f:
        sep = "\t" if f.read(200).count("\t") > 3 else ","
    df = pd.read_csv(path, sep=sep, low_memory=False)
    df.columns = df.columns.str.strip().str.lower()
    lc = "label" if "label" in df.columns else next((c for c in df.columns if "label" in c or "attack_cat" in c), None)
    if lc is None:
        raise ValueError("Cannot find label column in UNSW dataset")
    y = (~df[lc].astype(str).str.strip().str.lower().isin(["0", "normal", "benign"])).astype(int).values
    feat = df.drop(columns=[c for c in [lc, "id"] if c in df.columns])
    return _prep_tabular(feat, y)


def load_from_kdd(path: str):
    import pandas as pd
    df = pd.read_csv(path, header=None, low_memory=False, on_bad_lines="skip")
    last, second = df.iloc[:, -1], df.iloc[:, -2]
    if second.dtype == object or (last.dtype != object and second.dtype == object):
        y_raw, feat = second, df.iloc[:, :-2]
    else:
        y_raw, feat = last, df.iloc[:, :-1]
    y = (y_raw.astype(str).str.strip().str.rstrip(".").str.lower() != "normal").astype(int).values
    return _prep_tabular(feat, y)


def load_from_neo4j():
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
    from neo4j import GraphDatabase
    from gnn.graph_export import export_pyg
    drv = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j", "password"))
    data, meta = export_pyg(drv)
    host_idx = torch.where(data.x[:, 0] > 0.5)[0]
    labels = torch.zeros(data.num_nodes, dtype=torch.long)
    pos_hosts = set()
    host_scores = {}
    rules = {"ioc": 0, "vuln": 0, "conn_abnormal": 0, "dns_abnormal": 0}
    q = """
    MATCH (h:Host)
    OPTIONAL MATCH (h)-[:HAS_VULN]->(v:Vuln)
    WITH h, count(v) AS vuln_cnt
    OPTIONAL MATCH (h)-[c:CONNECTS]->()
    WITH h, vuln_cnt, count(c) AS conn_cnt,
         sum(CASE WHEN coalesce(c.state,'') IN ['S0','REJ','RSTO','RSTOS0','RSTR'] THEN 1 ELSE 0 END) AS fail_cnt,
         count(DISTINCT c.dport) AS uniq_dports,
         avg(coalesce(c.orig_bytes,0)+coalesce(c.resp_bytes,0)) AS avg_bytes
    OPTIONAL MATCH (h)-[q:QUERIES]->(d:Domain)
    WITH h, vuln_cnt, conn_cnt, fail_cnt, uniq_dports, coalesce(avg_bytes,0) AS avg_bytes,
         count(q) AS dns_cnt, count(DISTINCT d) AS uniq_domains,
         avg(size(coalesce(d.name,''))) AS avg_domain_len
    RETURN h.ip AS ip, coalesce(h.is_malicious,false) AS ioc_flag, coalesce(h.intel_score,0.0) AS intel_score,
           vuln_cnt, conn_cnt, fail_cnt, uniq_dports, avg_bytes, dns_cnt, uniq_domains, coalesce(avg_domain_len,0.0) AS avg_domain_len
    """
    with drv.session() as s:
        for r in s.run(q):
            ip = r["ip"]
            if not ip:
                continue
            score = 0
            ioc_hit = bool(r["ioc_flag"]) or float(r["intel_score"] or 0.0) >= 0.8
            vuln_hit = int(r["vuln_cnt"] or 0) >= 1
            conn_cnt = int(r["conn_cnt"] or 0)
            fail_cnt = int(r["fail_cnt"] or 0)
            conn_abn = ((conn_cnt >= 30 and fail_cnt / max(conn_cnt, 1) >= 0.6) or int(r["uniq_dports"] or 0) >= 20 or float(r["avg_bytes"] or 0.0) >= 5e5)
            dns_abn = ((int(r["dns_cnt"] or 0) >= 20 and int(r["uniq_domains"] or 0) >= 15) or float(r["avg_domain_len"] or 0.0) >= 30.0)
            if ioc_hit:
                score += 3; rules["ioc"] += 1
            if vuln_hit:
                score += 2; rules["vuln"] += 1
            if conn_abn:
                score += 2; rules["conn_abnormal"] += 1
            if dns_abn:
                score += 1; rules["dns_abnormal"] += 1
            host_scores[ip] = score
            if score >= 3:
                pos_hosts.add(ip)
    p = 0
    for i in host_idx.tolist():
        nid = meta["node_ids"][i]
        if nid in pos_hosts:
            labels[i] = 1
            p += 1
    min_pos = max(20, int(0.01 * host_idx.numel()))
    if p < min_pos:
        relax_hosts = {ip for ip, score in host_scores.items() if score >= 2}
        add_cnt = 0
        for i in host_idx.tolist():
            nid = meta["node_ids"][i]
            if nid in relax_hosts and labels[i].item() == 0:
                labels[i] = 1
                p += 1
                add_cnt += 1
        if add_cnt > 0:
            print(f"[neo4j] relaxed promote from score>=2, added={add_cnt}, positives={p}")
    if p < 2:
        with drv.session() as s:
            vhosts = {r["ip"] for r in s.run("MATCH (h:Host)-[:HAS_VULN]->(:Vuln) RETURN DISTINCT h.ip AS ip") if r["ip"]}
        for i in host_idx.tolist():
            nid = meta["node_ids"][i]
            if nid in vhosts and labels[i].item() == 0:
                labels[i] = 1
                p += 1
        print(f"[neo4j] fallback promote from HAS_VULN, positives={p}")
    print(f"[neo4j] host-only labels: hosts={host_idx.numel()}, positives={int(labels[host_idx].sum().item())}, rules={rules}")
    drv.close()
    return data, meta["edge_type"], labels, meta["node_ids"], host_idx


def _safe_auc(y_true, y_score):
    if np.unique(y_true).size < 2:
        return 0.0
    try:
        v = roc_auc_score(y_true, y_score)
        return 0.0 if np.isnan(v) else float(v)
    except Exception:
        return 0.0


def train_once(model_cls, model_kwargs, data, edge_type, labels, train_mask, test_mask, epochs=200):
    data = data.to(DEVICE)
    labels = labels.to(DEVICE)
    train_mask = train_mask.to(DEVICE)
    test_mask = test_mask.to(DEVICE)
    et = edge_type.to(DEVICE) if edge_type is not None else None
    model = model_cls(**model_kwargs).to(DEVICE)
    opt = torch.optim.Adam(model.parameters(), lr=5e-3, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs, eta_min=1e-5)
    train_idx = train_mask.nonzero(as_tuple=True)[0]
    if train_idx.numel() == 0:
        return {"precision": 0.0, "recall": 0.0, "f1": 0.0, "accuracy": 0.0, "auc": 0.0,
                "train_time_s": 0.0, "infer_ms": 0.0, "params": sum(p.numel() for p in model.parameters() if p.requires_grad),
                "train_losses": [], "val_f1s": []}
    pos, neg = int((labels[train_idx] == 1).sum().item()), int((labels[train_idx] == 0).sum().item())
    if pos > 0 and neg > 0:
        alpha_pos = min(0.85, max(0.55, neg / (pos + neg)))
        alpha = torch.tensor([1.0 - alpha_pos, alpha_pos], dtype=torch.float, device=DEVICE)
    else:
        alpha = torch.tensor([0.5, 0.5], dtype=torch.float, device=DEVICE)
    losses, f1s = [], []
    best_f1, best_state = -1.0, {k: v.clone() for k, v in model.state_dict().items()}
    t0 = time.time()
    for ep in range(1, epochs + 1):
        model.train(); opt.zero_grad()
        out = model(data.x, data.edge_index, et)
        b = _sample_train_indices(train_idx, labels, torch.softmax(out, dim=1)[:, 1].detach(), 4, 0.6)
        if b.numel() == 0:
            break
        loss = _focal_loss(out[b], labels[b], alpha=alpha, gamma=2.0)
        loss.backward(); opt.step(); scheduler.step()
        if ep % 10 == 0:
            model.eval()
            with torch.no_grad():
                pred = model(data.x, data.edge_index, et).argmax(1)
            em = test_mask if test_mask.any() else train_mask
            f1 = f1_score(labels[em].cpu(), pred[em].cpu(), average="macro", zero_division=0)
            losses.append(round(float(loss.item()), 4)); f1s.append(round(float(f1), 4))
            if f1 > best_f1:
                best_f1 = float(f1); best_state = {k: v.clone() for k, v in model.state_dict().items()}
    infer_t = time.time()
    model.load_state_dict(best_state); model.eval()
    with torch.no_grad():
        out = model(data.x, data.edge_index, et)
        pred = out.argmax(1)
        prob = torch.softmax(out, 1)[:, 1]
    infer_ms = (time.time() - infer_t) * 1000
    em = test_mask if test_mask.any() else train_mask
    yt = labels[em].cpu().numpy(); yp = pred[em].cpu().numpy(); ypr = prob[em].cpu().numpy()
    return {
        "precision": round(float(precision_score(yt, yp, average="macro", zero_division=0)), 4),
        "recall": round(float(recall_score(yt, yp, average="macro", zero_division=0)), 4),
        "f1": round(float(f1_score(yt, yp, average="macro", zero_division=0)), 4),
        "accuracy": round(float(accuracy_score(yt, yp)), 4),
        "auc": round(_safe_auc(yt, ypr), 4),
        "train_time_s": round(time.time() - t0, 2),
        "infer_ms": round(float(infer_ms), 2),
        "params": sum(p.numel() for p in model.parameters() if p.requires_grad),
        "train_losses": losses,
        "val_f1s": f1s,
    }


def cross_validate(model_cls, model_kwargs, data, edge_type, labels, epochs=80, folds=5, supervised_idx=None):
    n = data.num_nodes
    if supervised_idx is None:
        supervised_idx = torch.arange(n, dtype=torch.long)
    sup = supervised_idx.cpu().long()
    y = labels[sup].cpu().numpy()
    splits, used_folds, note = _build_safe_splits(y, folds, seed=42)
    if not splits:
        z = {"precision": 0.0, "recall": 0.0, "f1": 0.0, "accuracy": 0.0, "auc": 0.0, "infer_ms": 0.0,
             "train_losses": [], "val_f1s": [], "params": 0, "train_time_s": 0.0}
        return {"mean": z, "std": {k: 0.0 for k in ["precision", "recall", "f1", "accuracy", "auc", "infer_ms"]},
                "folds": [], "effective_folds": 0, "cv_note": note}
    if note:
        print(f"  [CV NOTE] {note}")
    fr = []
    sup_np = sup.numpy()
    for i, (tr, te) in enumerate(splits, 1):
        tr_nodes = torch.from_numpy(sup_np[tr]).long(); te_nodes = torch.from_numpy(sup_np[te]).long()
        tm = torch.zeros(n, dtype=torch.bool); vm = torch.zeros(n, dtype=torch.bool)
        tm[tr_nodes] = True; vm[te_nodes] = True
        r = train_once(model_cls, model_kwargs, data, edge_type, labels, tm, vm, epochs)
        fr.append(r)
        print(f"  Fold {i}/{used_folds}: F1={r['f1']:.4f} AUC={r['auc']:.4f}")
    keys = ["precision", "recall", "f1", "accuracy", "auc", "infer_ms"]
    mean = {k: round(float(np.mean([r[k] for r in fr])), 4) for k in keys}
    std = {k: round(float(np.std([r[k] for r in fr])), 4) for k in keys}
    mean["train_losses"] = fr[-1]["train_losses"]; mean["val_f1s"] = fr[-1]["val_f1s"]
    mean["params"] = fr[0]["params"]; mean["train_time_s"] = round(float(np.mean([r["train_time_s"] for r in fr])), 2)
    out = {"mean": mean, "std": std, "folds": fr, "effective_folds": used_folds}
    if note:
        out["cv_note"] = note
    return out

def run_baselines(data, labels, folds=5, supervised_idx=None):
    y_all = labels.cpu().numpy(); x_all = data.x.cpu().numpy()
    if supervised_idx is None:
        idx = np.arange(len(y_all))
    else:
        idx = supervised_idx.cpu().numpy() if isinstance(supervised_idx, torch.Tensor) else np.asarray(supervised_idx)
    x = x_all[idx]; y = y_all[idx]
    splits, used_folds, note = _build_safe_splits(y, folds, seed=42)
    if not splits:
        print("  [Baseline NOTE] Only one class in labels, baselines skipped.")
        return {}
    if note:
        print(f"  [Baseline NOTE] {note}")
    models = {
        "LR": LogisticRegression(max_iter=500, random_state=42),
        "RF": RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
        "SVM": make_pipeline(StandardScaler(), LinearSVC(max_iter=3000, random_state=42)),
        "GBDT": GradientBoostingClassifier(n_estimators=100, random_state=42),
    }
    out = {}
    for n, clf in models.items():
        f1s = []; ps = []; rs = []; accs = []; skipped = 0; t0 = time.time()
        for tr, te in splits:
            y_tr = y[tr]; y_te = y[te]
            if np.unique(y_tr).size < 2:
                skipped += 1; yp = np.full_like(y_te, fill_value=int(y_tr[0]))
            else:
                try:
                    clf.fit(x[tr], y_tr); yp = clf.predict(x[te])
                except Exception:
                    skipped += 1; yp = np.full_like(y_te, fill_value=int(np.bincount(y_tr).argmax()))
            f1s.append(f1_score(y_te, yp, average="macro", zero_division=0))
            ps.append(precision_score(y_te, yp, average="macro", zero_division=0))
            rs.append(recall_score(y_te, yp, average="macro", zero_division=0))
            accs.append(accuracy_score(y_te, yp))
        out[n] = {
            "mean": {
                "f1": round(float(np.mean(f1s)), 4), "precision": round(float(np.mean(ps)), 4),
                "recall": round(float(np.mean(rs)), 4), "accuracy": round(float(np.mean(accs)), 4),
                "auc": 0.0, "infer_ms": 0.0, "params": 0, "train_time_s": round(time.time() - t0, 2),
            },
            "std": {
                "f1": round(float(np.std(f1s)), 4), "precision": round(float(np.std(ps)), 4),
                "recall": round(float(np.std(rs)), 4), "accuracy": round(float(np.std(accs)), 4),
                "auc": 0.0, "infer_ms": 0.0,
            },
            "effective_folds": used_folds, "skipped_folds": skipped,
        }
        print(f"  {n}: F1={out[n]['mean']['f1']:.4f} ± {out[n]['std']['f1']:.4f}")
    return out


def run_ablation(data, edge_type, labels, epochs=80, folds=3, supervised_idx=None):
    class HeteroGNN_NoTypeProj(torch.nn.Module):
        def __init__(self, in_channels=9, hidden=64, num_classes=2, **kw):
            super().__init__()
            from torch_geometric.nn import GATConv
            self.proj = torch.nn.Linear(in_channels, hidden)
            self.conv1 = GATConv(hidden, hidden // 4, heads=4, dropout=0.2, add_self_loops=False)
            self.conv2 = GATConv(hidden, hidden // 4, heads=4, dropout=0.2, add_self_loops=False)
            self.cls = torch.nn.Linear(hidden, num_classes)
        def forward(self, x, edge_index, edge_type=None):
            h = F.relu(self.proj(x))
            h = F.dropout(F.relu(self.conv1(h, edge_index)) + h, 0.3, self.training)
            h = F.dropout(F.relu(self.conv2(h, edge_index)) + h, 0.3, self.training)
            return self.cls(h)

    from torch_geometric.nn import SAGEConv
    class HeteroGNN_NoEdgeAttn(torch.nn.Module):
        def __init__(self, in_channels=9, hidden=64, num_classes=2, **kw):
            super().__init__(); self.conv1 = SAGEConv(in_channels, hidden); self.conv2 = SAGEConv(hidden, num_classes)
        def forward(self, x, edge_index, edge_type=None):
            x = F.relu(self.conv1(x, edge_index)); return self.conv2(F.dropout(x, 0.3, self.training), edge_index)

    class HeteroGNN_NoResidual(torch.nn.Module):
        def __init__(self, in_channels=9, hidden=64, num_classes=2, **kw):
            super().__init__()
            from torch_geometric.nn import GATConv
            self.proj = torch.nn.Linear(in_channels, hidden)
            self.conv1 = GATConv(hidden, hidden // 4, heads=4, dropout=0.2, add_self_loops=False)
            self.conv2 = GATConv(hidden, hidden // 4, heads=4, dropout=0.2, add_self_loops=False)
            self.cls = torch.nn.Linear(hidden, num_classes)
        def forward(self, x, edge_index, edge_type=None):
            h = F.relu(self.proj(x)); h = F.dropout(F.relu(self.conv1(h, edge_index)), 0.3, self.training)
            h = F.dropout(F.relu(self.conv2(h, edge_index)), 0.3, self.training); return self.cls(h)

    inc = data.num_features
    vars = {
        "HeteroGNN (Full)": (HeteroGNN, {"in_channels": inc}),
        "w/o TypeProj": (HeteroGNN_NoTypeProj, {"in_channels": inc}),
        "w/o EdgeAttn (SAGE)": (HeteroGNN_NoEdgeAttn, {"in_channels": inc}),
        "w/o Residual": (HeteroGNN_NoResidual, {"in_channels": inc}),
        "LightGNN (Baseline)": (LightGNN, {"in_channels": inc}),
    }
    out = {}
    for n, (cls, kw) in vars.items():
        print(f"  消融: {n}")
        out[n] = cross_validate(cls, kw, data, edge_type, labels, epochs=epochs, folds=folds, supervised_idx=supervised_idx)
    return out


def _build_save_masks(labels, supervised_idx, n_nodes):
    y = labels[supervised_idx].cpu().numpy(); splits, _, _ = _build_safe_splits(y, 5, seed=7)
    tm = torch.zeros(n_nodes, dtype=torch.bool); vm = torch.zeros(n_nodes, dtype=torch.bool)
    if splits:
        sup = supervised_idx.cpu().numpy(); tr, te = splits[0]
        tm[torch.from_numpy(sup[tr]).long()] = True; vm[torch.from_numpy(sup[te]).long()] = True
    else:
        p = supervised_idx[torch.randperm(supervised_idx.numel())]; c = max(1, int(0.8 * p.numel()))
        tm[p[:c]] = True
        if c < p.numel():
            vm[p[c:]] = True
        else:
            vm[p[-1:]] = True
    return tm, vm


def _fit_and_save_model(data, edge_type, labels, train_mask, epochs):
    model = HeteroGNN(in_channels=data.num_features).to(DEVICE)
    opt = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=5e-4)
    data = data.to(DEVICE); labels = labels.to(DEVICE)
    et = edge_type.to(DEVICE) if edge_type is not None else None
    train_idx = train_mask.to(DEVICE).nonzero(as_tuple=True)[0]
    pos, neg = int((labels[train_idx] == 1).sum().item()), int((labels[train_idx] == 0).sum().item())
    if pos == 0 or neg == 0:
        alpha = torch.tensor([0.5, 0.5], dtype=torch.float, device=DEVICE)
    else:
        alpha_pos = min(0.85, max(0.55, neg / (pos + neg)))
        alpha = torch.tensor([1.0 - alpha_pos, alpha_pos], dtype=torch.float, device=DEVICE)
    for _ in range(epochs):
        model.train(); opt.zero_grad(); out = model(data.x, data.edge_index, et)
        b = _sample_train_indices(train_idx, labels, torch.softmax(out, dim=1)[:, 1].detach(), 4, 0.6)
        if b.numel() == 0:
            break
        loss = _focal_loss(out[b], labels[b], alpha=alpha, gamma=2.0)
        loss.backward(); opt.step()
    torch.save(model.state_dict(), MODEL_PATH)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--source", choices=["random", "cicids", "unsw", "kdd", "neo4j"], default="random")
    p.add_argument("--data", default="")
    p.add_argument("--epochs", type=int, default=200)
    p.add_argument("--folds", type=int, default=5)
    p.add_argument("--experiment", choices=["quick", "full", "multi"], default="quick")
    a = p.parse_args()
    print(f"设备: {DEVICE}")
    torch.manual_seed(42); np.random.seed(42)

    if a.source == "neo4j":
        data, edge_type, labels, _, supervised_idx = load_from_neo4j()
    elif a.source == "cicids" and a.data:
        data, edge_type, labels = load_from_cicids(a.data); supervised_idx = torch.arange(data.num_nodes, dtype=torch.long)
    elif a.source == "unsw" and a.data:
        data, edge_type, labels = load_from_unsw(a.data); supervised_idx = torch.arange(data.num_nodes, dtype=torch.long)
    elif a.source == "kdd" and a.data:
        data, edge_type, labels = load_from_kdd(a.data); supervised_idx = torch.arange(data.num_nodes, dtype=torch.long)
    else:
        print("使用随机数据（可复现）...")
        data, edge_type, labels = make_random_data(); supervised_idx = torch.arange(data.num_nodes, dtype=torch.long)

    sup = labels[supervised_idx]
    print(f"图: {data.num_nodes} 节点, {data.num_edges} 边, {data.num_features} 特征")
    print(f"监督目标: {supervised_idx.numel()} 节点, 标签(监督子集) 正常={(sup==0).sum()}, 恶意={(sup==1).sum()}")

    is_random = a.source == "random" or (a.source in ("cicids", "unsw", "kdd") and not a.data)
    all_results = {
        "dataset": a.source,
        "training_source": "random_synthetic" if is_random else a.source,
        "training_note": "random synthetic pipeline check" if is_random else f"source dataset: {a.source}",
        "n_nodes": data.num_nodes, "n_edges": data.num_edges, "n_features": data.num_features,
        "n_supervised_nodes": int(supervised_idx.numel()), "n_supervised_pos": int((sup==1).sum().item()), "n_supervised_neg": int((sup==0).sum().item()),
        "folds": a.folds, "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), "models": {}, "ablation": {}, "baselines": {},
    }

    print(f"\n[1/3] HeteroGNN {a.folds}折交叉验证...")
    r = cross_validate(HeteroGNN, {"in_channels": data.num_features}, data, edge_type, labels, a.epochs, a.folds, supervised_idx=supervised_idx)
    all_results["models"]["HeteroGNN"] = r
    m = r["mean"]
    print(f"  HeteroGNN: F1={m['f1']:.4f}±{r['std']['f1']:.4f}  AUC={m['auc']:.4f}  Infer={m['infer_ms']:.1f}ms  Params={m['params']:,}")

    tm, vm = _build_save_masks(labels, supervised_idx, data.num_nodes)
    _ = train_once(HeteroGNN, {"in_channels": data.num_features}, data, edge_type, labels, tm, vm, a.epochs)
    _fit_and_save_model(data, edge_type, labels, tm, a.epochs)
    print(f"  模型已保存: {MODEL_PATH}")

    if a.experiment == "full":
        print(f"\n[2/3] 消融实验（{min(a.folds, 3)}折）...")
        all_results["ablation"] = run_ablation(data, edge_type, labels, a.epochs, folds=min(a.folds, 3), supervised_idx=supervised_idx)
        print(f"\n[3/3] 传统基线对比（{a.folds}折）...")
        all_results["baselines"] = run_baselines(data, labels, a.folds, supervised_idx=supervised_idx)
    elif a.experiment == "multi":
        print("\n[2/3] 消融实验...")
        all_results["ablation"] = run_ablation(data, edge_type, labels, a.epochs, folds=min(a.folds, 3), supervised_idx=supervised_idx)
        print("\n[3/3] 传统基线...")
        all_results["baselines"] = run_baselines(data, labels, a.folds, supervised_idx=supervised_idx)
    else:
        print("\n[2/3] LightGNN 基线对比...")
        r2 = cross_validate(LightGNN, {"in_channels": data.num_features}, data, edge_type, labels, a.epochs, a.folds, supervised_idx=supervised_idx)
        all_results["models"]["LightGNN"] = r2
        print(f"  LightGNN: F1={r2['mean']['f1']:.4f}±{r2['std']['f1']:.4f}")
        print("\n[3/3] 传统基线...")
        all_results["baselines"] = run_baselines(data, labels, a.folds, supervised_idx=supervised_idx)

    with open(RESULTS_PATH, "w", encoding="utf-8") as f:
        json.dump(all_results, f, ensure_ascii=False, indent=2)
    print(f"\n实验结果已保存: {RESULTS_PATH}")
    print("\n" + "="*60)
    print(f"{'方法':<22} {'F1':>8} {'±':>6} {'AUC':>8} {'Infer(ms)':>10}")
    print("-"*60)
    for n, res in all_results["models"].items():
        mm, ss = res["mean"], res["std"]
        print(f"{n:<22} {mm['f1']:>8.4f} {ss['f1']:>6.4f} {mm['auc']:>8.4f} {mm['infer_ms']:>10.1f}")
    for n, res in all_results["baselines"].items():
        mm, ss = res["mean"], res["std"]
        print(f"{n:<22} {mm['f1']:>8.4f} {ss['f1']:>6.4f} {'N/A':>8} {'N/A':>10}")
    print("="*60)


if __name__ == "__main__":
    main()
