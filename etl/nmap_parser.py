"""
Nmap XML → Neo4j
用法: python etl/nmap_parser.py --input scan.xml
"""
import xml.etree.ElementTree as ET
import argparse
from datetime import datetime
from neo4j import GraphDatabase

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "password")


def import_nmap(xml_path: str, driver, batch_id: str = None):
    batch_id = batch_id or datetime.now().strftime("%Y%m%d%H%M%S")
    now = datetime.now().isoformat()
    tree = ET.parse(xml_path)
    with driver.session() as s:
        for host in tree.findall("host"):
            addr = host.find("address")
            if addr is None:
                continue
            ip = addr.get("addr")
            state = host.find("status")
            is_up = state is not None and state.get("state") == "up"

            s.run(
                "MERGE (h:Host {ip:$ip}) "
                "SET h.state=$state, h.last_seen=$now, h.batch_id=$bid",
                ip=ip, state="up" if is_up else "down", now=now, bid=batch_id
            )

            # 服务/端口
            for port in host.findall(".//port"):
                pid = int(port.get("portid"))
                proto = port.get("protocol", "tcp")
                state_el = port.find("state")
                port_state = state_el.get("state") if state_el is not None else "unknown"
                svc = port.find("service")
                svc_name = svc.get("name", "unknown") if svc is not None else "unknown"
                version = svc.get("version", "") if svc is not None else ""

                s.run("""
                    MERGE (p:Service {port:$pid, proto:$proto})
                    SET p.name=$name, p.version=$version, p.state=$state,
                        p.last_seen=$now, p.batch_id=$bid
                    WITH p
                    MATCH (h:Host {ip:$ip})
                    MERGE (h)-[:RUNS {proto:$proto}]->(p)
                """, pid=pid, proto=proto, name=svc_name,
                     version=version, state=port_state, ip=ip, now=now, bid=batch_id)

            # 漏洞（NSE脚本输出）
            for script in host.findall(".//script"):
                sid = script.get("id", "")
                if "vuln" in sid or "cve" in sid.lower():
                    output = script.get("output", "")[:200]
                    s.run("""
                        MERGE (v:Vuln {script_id:$sid})
                        SET v.output=$output, v.last_seen=$now, v.batch_id=$bid
                        WITH v
                        MATCH (h:Host {ip:$ip})
                        MERGE (h)-[:HAS_VULN]->(v)
                    """, sid=sid, output=output, ip=ip, now=now, bid=batch_id)

    print(f"[nmap] 导入完成: {xml_path} (batch={batch_id})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="Nmap XML文件路径")
    parser.add_argument("--uri", default=NEO4J_URI)
    parser.add_argument("--user", default="neo4j")
    parser.add_argument("--password", default="password")
    args = parser.parse_args()

    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    import_nmap(args.input, driver)
    driver.close()
