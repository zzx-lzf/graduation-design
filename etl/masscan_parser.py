"""
Masscan JSON → Neo4j
Masscan 默认输出格式: masscan -oJ output.json
用法: python etl/masscan_parser.py --input scan.json
"""
import json
import argparse
from datetime import datetime
from neo4j import GraphDatabase

NEO4J_URI  = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "password")


def import_masscan(json_path: str, driver, batch_id: str = None):
    batch_id = batch_id or datetime.now().strftime("%Y%m%d%H%M%S")
    now = datetime.now().isoformat()

    with open(json_path, encoding="utf-8") as f:
        content = f.read().strip()
    # Masscan JSON 可能以逗号结尾，修复为合法 JSON 数组
    if content.endswith(","):
        content = content[:-1]
    if not content.startswith("["):
        content = "[" + content + "]"
    records = json.loads(content)

    with driver.session() as s:
        for rec in records:
            ip = rec.get("ip")
            if not ip:
                continue

            s.run(
                "MERGE (h:Host {ip:$ip}) "
                "SET h.state='up', h.last_seen=$now, h.batch_id=$bid, h.source='masscan'",
                ip=ip, now=now, bid=batch_id
            )

            for port_info in rec.get("ports", []):
                pid   = port_info.get("port")
                proto = port_info.get("proto", "tcp")
                state = port_info.get("status", "open")
                if pid is None:
                    continue

                s.run("""
                    MERGE (p:Service {port:$pid, proto:$proto})
                    SET p.state=$state, p.last_seen=$now, p.batch_id=$bid, p.source='masscan'
                    WITH p
                    MATCH (h:Host {ip:$ip})
                    MERGE (h)-[:RUNS {proto:$proto}]->(p)
                """, pid=pid, proto=proto, state=state, ip=ip, now=now, bid=batch_id)

    print(f"[masscan] 导入完成: {json_path} (batch={batch_id})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="Masscan JSON 文件路径")
    parser.add_argument("--uri",      default=NEO4J_URI)
    parser.add_argument("--user",     default="neo4j")
    parser.add_argument("--password", default="password")
    args = parser.parse_args()

    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    import_masscan(args.input, driver)
    driver.close()
