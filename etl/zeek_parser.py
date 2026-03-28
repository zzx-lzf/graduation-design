"""
Zeek JSON日志 → Neo4j
支持 conn.log / dns.log / http.log
用法: python etl/zeek_parser.py --input conn.log --type conn
"""
import json
import argparse
from datetime import datetime
from typing import Optional
from neo4j import GraphDatabase

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "password")


def _parse_line(line: str) -> Optional[dict]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        return None


def import_conn(path: str, driver, batch_id: str = None):
    """conn.log: 建立 IP-[:CONNECTS]->IP 边，携带流量特征（MERGE 增量安全）"""
    batch_id = batch_id or datetime.now().strftime("%Y%m%d%H%M%S")
    now = datetime.now().isoformat()
    with driver.session() as s, open(path, encoding="utf-8") as f:
        for line in f:
            r = _parse_line(line)
            if not r:
                continue
            src, dst = r.get("id.orig_h"), r.get("id.resp_h")
            if not src or not dst:
                continue
            dport = r.get("id.resp_p", 0)
            proto = r.get("proto", "tcp")
            duration = r.get("duration", 0.0)
            orig_bytes = r.get("orig_bytes", 0)
            resp_bytes = r.get("resp_bytes", 0)
            conn_state = r.get("conn_state", "")

            s.run("""
                MERGE (a:Host {ip:$src})
                  ON CREATE SET a.first_seen=$now
                  SET a.last_seen=$now, a.batch_id=$bid
                MERGE (b:Host {ip:$dst})
                  ON CREATE SET b.first_seen=$now
                  SET b.last_seen=$now, b.batch_id=$bid
                MERGE (a)-[c:CONNECTS {dport:$dport, proto:$proto}]->(b)
                  SET c.duration=$dur, c.orig_bytes=$ob,
                      c.resp_bytes=$rb, c.state=$state,
                      c.last_seen=$now, c.batch_id=$bid
            """, src=src, dst=dst, dport=dport, proto=proto,
                 dur=duration, ob=orig_bytes, rb=resp_bytes,
                 state=conn_state, now=now, bid=batch_id)
    print(f"[zeek/conn] 导入完成: {path} (batch={batch_id})")


def import_dns(path: str, driver, batch_id: str = None):
    """dns.log: 建立 IP-[:QUERIES]->Domain 边"""
    batch_id = batch_id or datetime.now().strftime("%Y%m%d%H%M%S")
    now = datetime.now().isoformat()
    with driver.session() as s, open(path, encoding="utf-8") as f:
        for line in f:
            r = _parse_line(line)
            if not r:
                continue
            src = r.get("id.orig_h")
            query = r.get("query")
            if not src or not query:
                continue
            qtype = r.get("qtype_name", "A")
            answers = r.get("answers", [])

            s.run("""
                MERGE (h:Host {ip:$src})
                  SET h.last_seen=$now, h.batch_id=$bid
                MERGE (d:Domain {name:$domain})
                  SET d.last_seen=$now, d.batch_id=$bid
                MERGE (h)-[q:QUERIES {qtype:$qtype}]->(d)
                  SET q.last_seen=$now, q.batch_id=$bid
            """, src=src, domain=query, qtype=qtype, now=now, bid=batch_id)

            # 解析结果 Domain -> IP
            for ans in (answers if isinstance(answers, list) else [answers]):
                if ans and "." in ans:
                    s.run("""
                        MERGE (d:Domain {name:$domain})
                        MERGE (r:Host {ip:$ans})
                        MERGE (d)-[:RESOLVES_TO]->(r)
                    """, domain=query, ans=ans)
    print(f"[zeek/dns] 导入完成: {path} (batch={batch_id})")


def import_http(path: str, driver, batch_id: str = None):
    """http.log: 建立 IP-[:HTTP_REQ]->Domain/IP 边（MERGE 增量安全）"""
    batch_id = batch_id or datetime.now().strftime("%Y%m%d%H%M%S")
    now = datetime.now().isoformat()
    with driver.session() as s, open(path, encoding="utf-8") as f:
        for line in f:
            r = _parse_line(line)
            if not r:
                continue
            src = r.get("id.orig_h")
            dst = r.get("id.resp_h")
            host = r.get("host", dst)
            uri = r.get("uri", "/")[:200]
            status = r.get("status_code", 0)
            if not src or not dst:
                continue

            s.run("""
                MERGE (a:Host {ip:$src})
                  SET a.last_seen=$now, a.batch_id=$bid
                MERGE (b:Host {ip:$dst})
                  SET b.last_seen=$now, b.batch_id=$bid
                MERGE (a)-[r:HTTP_REQ {host:$host}]->(b)
                  SET r.uri=$uri, r.status=$status,
                      r.last_seen=$now, r.batch_id=$bid
            """, src=src, dst=dst, host=host, uri=uri, status=status, now=now, bid=batch_id)
    print(f"[zeek/http] 导入完成: {path} (batch={batch_id})")


HANDLERS = {"conn": import_conn, "dns": import_dns, "http": import_http}

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--type", required=True, choices=HANDLERS.keys())
    parser.add_argument("--uri", default=NEO4J_URI)
    parser.add_argument("--user", default="neo4j")
    parser.add_argument("--password", default="password")
    args = parser.parse_args()

    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    HANDLERS[args.type](args.input, driver)
    driver.close()
