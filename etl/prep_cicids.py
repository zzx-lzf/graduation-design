"""
CIC-IDS2017 数据集准备脚本
数据集官方地址: https://www.unb.ca/cic/datasets/ids-2017.html
需手动下载 CSV 文件后放到 data/ 目录

用法:
  python etl/prep_cicids.py --input data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
  python etl/prep_cicids.py --input data/  # 合并目录下所有CSV

输出: data/cicids_merged.csv (清洗后，可直接传给 gnn/train.py)
"""
import os
import argparse
import numpy as np
import pandas as pd

# 保留的特征列（去掉IP/时间戳等非数值列）
DROP_COLS = [
    "Flow ID", " Source IP", " Destination IP", " Timestamp",
    "Source IP", "Destination IP", "Timestamp",
]

LABEL_COL_CANDIDATES = [" Label", "Label"]


def load_and_clean(path: str) -> pd.DataFrame:
    if os.path.isdir(path):
        dfs = []
        for f in os.listdir(path):
            if f.endswith(".csv"):
                print(f"  读取: {f}")
                dfs.append(pd.read_csv(os.path.join(path, f), low_memory=False))
        df = pd.concat(dfs, ignore_index=True)
    else:
        df = pd.read_csv(path, low_memory=False)

    df.columns = df.columns.str.strip()

    # 找标签列
    label_col = next((c for c in LABEL_COL_CANDIDATES if c.strip() in df.columns), None)
    if label_col is None:
        raise ValueError(f"找不到标签列，现有列: {list(df.columns)[:10]}")
    label_col = label_col.strip()

    # 删除无用列
    drop = [c for c in DROP_COLS if c.strip() in df.columns]
    df = df.drop(columns=drop, errors="ignore")

    # 清洗
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna()

    # 二值化标签: BENIGN=0, 其他=1
    df["label"] = (df[label_col] != "BENIGN").astype(int)
    df = df.drop(columns=[label_col])

    print(f"样本总数: {len(df)}, 正常: {(df['label']==0).sum()}, 攻击: {(df['label']==1).sum()}")
    return df


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="CSV文件或目录")
    parser.add_argument("--output", default="data/cicids_merged.csv")
    parser.add_argument("--sample", type=int, default=20000, help="采样数量(0=全量)")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)

    df = load_and_clean(args.input)

    if args.sample and len(df) > args.sample:
        # 分层采样保持比例
        df = df.groupby("label", group_keys=False).apply(
            lambda x: x.sample(min(len(x), args.sample // 2), random_state=42)
        ).reset_index(drop=True)
        print(f"采样后: {len(df)} 条")

    df.to_csv(args.output, index=False)
    print(f"已保存: {args.output}")
    print(f"\n下一步: python gnn/train.py --source cicids --data {args.output}")
