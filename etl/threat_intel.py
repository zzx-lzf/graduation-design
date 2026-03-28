"""
多源威胁情报接入模块
支持的情报源:
1. 本地 IOC 黑名单（CSV/TXT）
2. Feodo Tracker (abuse.ch) - 僵尸网络 C2 IP
3. URLhaus (abuse.ch) - 恶意 URL/域名
4. ThreatFox (abuse.ch) - IOC 数据库 API
5. Emerging Threats - 开源规则集 IP 黑名单
6. CINS Score - 恶意 IP 评分
"""
import os, csv, time, logging, json
from datetime import datetime
from pathlib import Path
from typing import Optional

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

log = logging.getLogger("threat-intel")

IOC_DIR = Path(__file__).parent / "ioc_data"

# ── 情报源定义 ────────────────────────────────────────────
INTEL_SOURCES = {
    "local_blacklist": {
        "name": "本地 IOC 黑名单",
        "type": "local",
        "description": "内置样本恶意 IP 和域名列表",
        "url": None,
    },
    "feodo_tracker": {
        "name": "Feodo Tracker",
        "type": "remote",
        "description": "abuse.ch 僵尸网络 C2 IP 列表",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        "timeout": 10,
    },
    "urlhaus": {
        "name": "URLhaus",
        "type": "remote",
        "description": "abuse.ch 恶意 URL 和域名",
        "url": "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "timeout": 10,
    },
    "threatfox": {
        "name": "ThreatFox",
        "type": "api",
        "description": "abuse.ch IOC 数据库 API",
        "url": "https://threatfox-api.abuse.ch/api/v1/",
        "timeout": 10,
    },
    "emerging_threats": {
        "name": "Emerging Threats",
        "type": "remote",
        "description": "开源规则集 IP 黑名单",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "timeout": 10,
    },
    "cins_score": {
        "name": "CINS Score",
        "type": "remote",
        "description": "恶意 IP 评分列表",
        "url": "https://cinsscore.com/list/ci-badguys.txt",
        "timeout": 10,
    },
}


class ThreatIntelManager:
    def __init__(self):
        self._ioc_db: dict[str, dict] = {}   # ip/domain -> {source, score, tags, type}
        self._source_stats: dict[str, dict] = {}
        self._last_update: Optional[str] = None
        self._load_local()

    # ── 本地黑名单加载 ────────────────────────────────────
    def _load_local(self):
        """启动时加载本地 IOC 文件"""
        count = 0
        ip_file = IOC_DIR / "malicious_ips.txt"
        domain_file = IOC_DIR / "malicious_domains.txt"

        for filepath, ioc_type in [(ip_file, "ip"), (domain_file, "domain")]:
            if not filepath.exists():
                continue
            with open(filepath, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(",")
                    if len(parts) < 2:
                        continue
                    ioc = parts[0].strip()
                    source = parts[1].strip() if len(parts) > 1 else "local_blacklist"
                    tags = parts[2].strip() if len(parts) > 2 else "Malicious"
                    score = float(parts[3].strip()) if len(parts) > 3 else 0.8
                    self._ioc_db[ioc] = {
                        "source": source, "score": score,
                        "tags": tags.split(":"), "type": ioc_type,
                        "added_at": datetime.now().isoformat(),
                    }
                    count += 1

        self._source_stats["local_blacklist"] = {
            "count": count, "status": "ok",
            "last_update": datetime.now().isoformat(),
        }
        log.info(f"本地 IOC 加载: {count} 条")

    # ── 远程情报拉取 ──────────────────────────────────────
    def _fetch_feodo(self) -> int:
        """拉取 Feodo Tracker C2 IP 列表"""
        if not HAS_REQUESTS:
            return 0
        src = INTEL_SOURCES["feodo_tracker"]
        try:
            resp = requests.get(src["url"], timeout=src["timeout"])
            resp.raise_for_status()
            count = 0
            for line in resp.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(",")
                ip = parts[0].strip() if parts else ""
                if ip and self._is_valid_ip(ip):
                    self._ioc_db[ip] = {
                        "source": "feodo_tracker", "score": 0.92,
                        "tags": ["C2", "Botnet"], "type": "ip",
                        "added_at": datetime.now().isoformat(),
                    }
                    count += 1
            return count
        except Exception as e:
            log.warning(f"Feodo Tracker 拉取失败: {e}")
            return 0

    def _fetch_emerging_threats(self) -> int:
        if not HAS_REQUESTS:
            return 0
        src = INTEL_SOURCES["emerging_threats"]
        try:
            resp = requests.get(src["url"], timeout=src["timeout"])
            resp.raise_for_status()
            count = 0
            for line in resp.text.splitlines():
                ip = line.strip()
                if ip and not ip.startswith("#") and self._is_valid_ip(ip):
                    self._ioc_db[ip] = {
                        "source": "emerging_threats", "score": 0.85,
                        "tags": ["Compromised", "Botnet"], "type": "ip",
                        "added_at": datetime.now().isoformat(),
                    }
                    count += 1
            return count
        except Exception as e:
            log.warning(f"Emerging Threats 拉取失败: {e}")
            return 0

    def _fetch_cins(self) -> int:
        if not HAS_REQUESTS:
            return 0
        src = INTEL_SOURCES["cins_score"]
        try:
            resp = requests.get(src["url"], timeout=src["timeout"])
            resp.raise_for_status()
            count = 0
            for line in resp.text.splitlines():
                ip = line.strip()
                if ip and not ip.startswith("#") and self._is_valid_ip(ip):
                    self._ioc_db[ip] = {
                        "source": "cins_score", "score": 0.80,
                        "tags": ["Scanner", "Malicious"], "type": "ip",
                        "added_at": datetime.now().isoformat(),
                    }
                    count += 1
            return count
        except Exception as e:
            log.warning(f"CINS Score 拉取失败: {e}")
            return 0

    def _fetch_threatfox(self) -> int:
        if not HAS_REQUESTS:
            return 0
        src = INTEL_SOURCES["threatfox"]
        try:
            payload = {"query": "get_iocs", "days": 3}
            resp = requests.post(src["url"], json=payload, timeout=src["timeout"])
            resp.raise_for_status()
            data = resp.json()
            count = 0
            for ioc in data.get("data", []):
                value = ioc.get("ioc_value", "")
                ioc_type = ioc.get("ioc_type", "")
                if not value:
                    continue
                t = "ip" if "ip" in ioc_type else "domain"
                self._ioc_db[value] = {
                    "source": "threatfox", "score": 0.88,
                    "tags": [ioc.get("malware_printable", "Malware")], "type": t,
                    "added_at": datetime.now().isoformat(),
                }
                count += 1
            return count
        except Exception as e:
            log.warning(f"ThreatFox 拉取失败: {e}")
            return 0

    # ── 公开接口 ──────────────────────────────────────────
    def fetch_all(self) -> dict:
        """拉取所有远程情报源，返回各源统计"""
        results = {}
        fetchers = [
            ("feodo_tracker",      self._fetch_feodo),
            ("emerging_threats",   self._fetch_emerging_threats),
            ("cins_score",         self._fetch_cins),
            ("threatfox",          self._fetch_threatfox),
        ]
        for source_id, fn in fetchers:
            t0 = time.time()
            count = fn()
            elapsed = round((time.time() - t0) * 1000)
            status = "ok" if count > 0 else "failed"
            results[source_id] = {
                "count": count, "status": status,
                "elapsed_ms": elapsed,
                "last_update": datetime.now().isoformat(),
            }
            self._source_stats[source_id] = results[source_id]
            log.info(f"{source_id}: {count} IOC, {elapsed}ms")

        self._last_update = datetime.now().isoformat()
        return results

    def enrich_graph(self, driver) -> dict:
        """将情报写入 Neo4j：更新 is_malicious 和 intel_tags"""
        updated = 0
        try:
            with driver.session() as s:
                for ioc, info in self._ioc_db.items():
                    if info["type"] == "ip":
                        s.run(
                            "MATCH (h:Host {ip:$ip}) "
                            "SET h.is_malicious=true, h.intel_score=$score, h.intel_tags=$tags, h.intel_source=$src",
                            ip=ioc, score=info["score"],
                            tags=",".join(info["tags"]), src=info["source"]
                        )
                    elif info["type"] == "domain":
                        s.run(
                            "MATCH (d:Domain {name:$name}) "
                            "SET d.is_malicious=true, d.intel_score=$score, d.intel_tags=$tags, d.intel_source=$src",
                            name=ioc, score=info["score"],
                            tags=",".join(info["tags"]), src=info["source"]
                        )
                    updated += 1
        except Exception as e:
            log.error(f"图谱情报写入失败: {e}")
        return {"updated": updated}

    def lookup(self, ioc: str) -> Optional[dict]:
        """查询单个 IOC"""
        return self._ioc_db.get(ioc)

    def get_ioc_summary(self) -> dict:
        """返回各源统计和 IOC 总览"""
        by_source: dict[str, int] = {}
        by_type: dict[str, int] = {}
        by_tag: dict[str, int] = {}
        for info in self._ioc_db.values():
            src = info["source"]
            by_source[src] = by_source.get(src, 0) + 1
            t = info["type"]
            by_type[t] = by_type.get(t, 0) + 1
            for tag in info["tags"]:
                by_tag[tag] = by_tag.get(tag, 0) + 1

        top_iocs = sorted(
            [{"ioc": k, **v} for k, v in self._ioc_db.items()],
            key=lambda x: -x["score"]
        )[:50]

        return {
            "total": len(self._ioc_db),
            "by_source": by_source,
            "by_type": by_type,
            "by_tag": dict(sorted(by_tag.items(), key=lambda x: -x[1])[:10]),
            "top_iocs": top_iocs,
            "last_update": self._last_update,
            "source_stats": self._source_stats,
            "sources": {
                sid: {**sinfo, "stats": self._source_stats.get(sid, {"count": 0, "status": "not_fetched"})}
                for sid, sinfo in INTEL_SOURCES.items()
            },
        }

    @staticmethod
    def _is_valid_ip(ip: str) -> bool:
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    mgr = ThreatIntelManager()
    print(f"本地 IOC: {len(mgr._ioc_db)} 条")
    summary = mgr.get_ioc_summary()
    print(f"按来源: {summary['by_source']}")
    print(f"按类型: {summary['by_type']}")
    print("拉取远程情报...")
    mgr.fetch_all()
    print(f"总 IOC: {mgr.get_ioc_summary()['total']} 条")
