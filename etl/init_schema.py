"""
Neo4j 图谱初始化: 创建索引和约束
首次使用前运行一次: python etl/init_schema.py
"""
from neo4j import GraphDatabase
import argparse

SCHEMA = [
    # 唯一约束（自动创建索引）
    "CREATE CONSTRAINT host_ip IF NOT EXISTS FOR (n:Host) REQUIRE n.ip IS UNIQUE",
    "CREATE CONSTRAINT domain_name IF NOT EXISTS FOR (n:Domain) REQUIRE n.name IS UNIQUE",
    "CREATE CONSTRAINT vuln_id IF NOT EXISTS FOR (n:Vuln) REQUIRE n.script_id IS UNIQUE",
    # 普通索引（加速查询）
    "CREATE INDEX service_port IF NOT EXISTS FOR (n:Service) ON (n.port)",
    "CREATE INDEX host_malicious IF NOT EXISTS FOR (n:Host) ON (n.is_malicious)",
]

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--uri", default="bolt://localhost:7687")
    parser.add_argument("--user", default="neo4j")
    parser.add_argument("--password", default="password")
    args = parser.parse_args()

    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    with driver.session() as s:
        for stmt in SCHEMA:
            try:
                s.run(stmt)
                print(f"OK: {stmt[:60]}...")
            except Exception as e:
                print(f"SKIP ({e}): {stmt[:60]}...")
    driver.close()
    print("Schema 初始化完成")
