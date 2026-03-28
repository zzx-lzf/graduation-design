"""
增量文件监听器（轮询模式，兼容 Windows）
监听指定目录，自动触发增量导入
用法: python etl/incremental_watcher.py --data-dir ./data --interval 30
"""
import os, time, logging, threading, argparse
from datetime import datetime
from pathlib import Path
from typing import Optional

log = logging.getLogger("watcher")


class IncrementalWatcher:
    def __init__(self, data_dir: str, driver=None, interval: int = 30):
        self.data_dir = Path(data_dir)
        self.driver = driver
        self.interval = interval
        self._seen: dict[str, float] = {}   # filepath -> mtime
        self._stats = {
            "total_imports": 0,
            "last_import": None,
            "history": [],          # 最近 20 条导入记录
            "running": False,
        }
        self._stop_event = threading.Event()

    def watch(self):
        """启动轮询监听（阻塞）"""
        self._stats["running"] = True
        log.info(f"开始监听目录: {self.data_dir}，间隔 {self.interval}s")
        while not self._stop_event.is_set():
            self._scan()
            self._stop_event.wait(self.interval)
        self._stats["running"] = False
        log.info("监听已停止")

    def watch_async(self) -> threading.Thread:
        """后台线程启动"""
        t = threading.Thread(target=self.watch, daemon=True)
        t.start()
        return t

    def stop(self):
        self._stop_event.set()

    def _scan(self):
        if not self.data_dir.exists():
            return
        for filepath in self.data_dir.rglob("*"):
            if not filepath.is_file():
                continue
            mtime = filepath.stat().st_mtime
            key = str(filepath)
            if key not in self._seen or self._seen[key] < mtime:
                self._seen[key] = mtime
                self.process_new_file(str(filepath))

    def process_new_file(self, filepath: str):
        """根据扩展名分发到对应 parser"""
        path = Path(filepath)
        ext = path.suffix.lower()
        name = path.name.lower()
        t0 = time.time()
        result = "skipped"

        try:
            if ext == ".xml" and self.driver:
                from etl.nmap_parser import import_nmap
                import_nmap(filepath, self.driver)
                result = "nmap"
            elif ext == ".json" and self.driver:
                from etl.masscan_parser import import_masscan
                import_masscan(filepath, self.driver)
                result = "masscan"
            elif ext == ".log" and self.driver:
                from etl.zeek_parser import import_conn, import_dns, import_http, HANDLERS
                if "conn" in name:
                    import_conn(filepath, self.driver)
                    result = "zeek/conn"
                elif "dns" in name:
                    import_dns(filepath, self.driver)
                    result = "zeek/dns"
                elif "http" in name:
                    import_http(filepath, self.driver)
                    result = "zeek/http"
            else:
                return  # 不支持的文件类型，静默跳过
        except Exception as e:
            log.error(f"导入失败 {filepath}: {e}")
            result = f"error: {e}"

        elapsed = round((time.time() - t0) * 1000)
        record = {
            "file": path.name,
            "type": result,
            "elapsed_ms": elapsed,
            "imported_at": datetime.now().isoformat(),
        }
        self._stats["total_imports"] += 1
        self._stats["last_import"] = record["imported_at"]
        self._stats["history"] = ([record] + self._stats["history"])[:20]
        log.info(f"导入完成: {path.name} ({result}, {elapsed}ms)")

    def get_stats(self) -> dict:
        return {**self._stats, "watched_files": len(self._seen)}

    def force_import(self, filepath: str):
        """手动触发单文件导入（忽略 mtime 缓存）"""
        self.process_new_file(filepath)


# 全局单例（供 API 使用）
_watcher: Optional[IncrementalWatcher] = None


def get_watcher(data_dir: str = None, driver=None, interval: int = 30) -> IncrementalWatcher:
    global _watcher
    if _watcher is None:
        _watcher = IncrementalWatcher(data_dir or "./data", driver, interval)
    return _watcher


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="./data")
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--uri", default="bolt://localhost:7687")
    parser.add_argument("--user", default="neo4j")
    parser.add_argument("--password", default="password")
    args = parser.parse_args()

    from neo4j import GraphDatabase
    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    watcher = IncrementalWatcher(args.data_dir, driver, args.interval)
    try:
        watcher.watch()
    except KeyboardInterrupt:
        print("\n监听已停止")
    finally:
        driver.close()
