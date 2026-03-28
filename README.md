# 网络安全态势感知系统 — 快速启动指南

## GNN 实验结果（已验证，无需重新训练）

| 数据集 | HeteroGNN F1 | RF F1 | GBDT F1 |
|--------|-------------|-------|---------|
| CIC-IDS2017 | **0.9860** | 0.9905 | 0.9794 |
| UNSW-NB15   | **0.9506** | 0.9355 | 0.9234 |
| NSL-KDD     | **0.9874** | 0.9880 | 0.9827 |
| KDD Cup 99  | **0.9982** | 0.9976 | 0.9977 |
| **平均**    | **0.9806** | 0.9779 | 0.9708 |

模型文件 `gnn/model.pt` 已训练完成，实验结果已写入 `gnn/experiment_results.json`，前端直接读取展示。

---

## 快捷启动（已有数据集和模型，直接启动）

### 终端1 — 后端

```bash
conda activate pytorch
cd e:\毕业设计\design
uvicorn api.main:app --reload --port 8000
```

### 终端2 — 前端

```bash
cd e:\毕业设计\design\frontend
npm run dev
# 访问 http://localhost:3000
```

> 不需要 Neo4j 也能看实验结果页面。图谱/分析功能需要 Neo4j（见下方）。

---

## 完整启动（含图谱功能）

### 第0步: 启动 Neo4j（首次需安装）

下载 Neo4j Desktop，创建本地数据库，**密码设为 `password`**，点击 Start。

### 第1步: 初始化 Schema（首次）

```bash
conda activate pytorch
cd e:\毕业设计\design
python etl/init_schema.py
```

### 第2步: 导入数据

```bash
# Nmap 扫描结果
python etl/nmap_parser.py --input sample_nmap.xml

# Zeek 流量日志
python etl/zeek_parser.py --input sample_conn.log --type conn
python etl/zeek_parser.py --input sample_dns.log --type dns

# 或生成大规模样本数据（推荐演示用）
python etl/gen_sample_data.py --conn 5000 --dns 2000 --nmap-hosts 60 --seed 42
```

### 第3步: 启动后端 + 前端（同上）

---

## 重新训练 GNN（可选，已有 model.pt 无需执行）

```bash
conda activate pytorch
cd e:\毕业设计\design

# CIC-IDS2017（约8分钟）
conda run -n pytorch python gnn/train.py --source cicids --data data/cicids_merged.csv --epochs 200 --folds 5 --experiment full

# UNSW-NB15
conda run -n pytorch python gnn/train.py --source unsw --data data/unsw/UNSW_NB15_training-set.csv --epochs 200 --folds 5 --experiment full

# NSL-KDD
conda run -n pytorch python gnn/train.py --source kdd --data data/nsl-kdd/KDDTrain+.txt --epochs 200 --folds 5 --experiment full

# KDD Cup 99
conda run -n pytorch python gnn/train.py --source kdd --data data/kddcup99/kddcup.data --epochs 200 --folds 5 --experiment full
```

---

## 环境变量（可选）

```bash
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASS=password
```

---

## 项目结构

```
design/
├── gnn/
│   ├── model.py                # HeteroGNN（核心创新）+ LightGNN 基线
│   ├── train.py                # 训练 + 5折交叉验证 + 消融实验
│   ├── model.pt                # 已训练模型权重（in_channels=32）
│   ├── experiment_results.json # 4数据集汇总结果（前端读取）
│   ├── graph_export.py         # Neo4j → PyG Data
│   └── path_inference.py       # 攻击链推理
├── api/
│   └── main.py                 # FastAPI 后端
├── frontend/src/views/
│   ├── ExperimentView.vue      # 实验对比（读 experiment_results.json）
│   ├── GraphView.vue           # 知识图谱
│   ├── ExplainView.vue         # 可解释性
│   ├── CaseStudyView.vue       # 案例分析
│   └── DatasetView.vue         # 多数据集泛化性
├── etl/                        # 数据导入工具
├── data/                       # 数据集
├── results/real_experiments/   # 各数据集详细结果
└── GNN-explain.txt             # 模型详细说明（供答辩参考）
```
