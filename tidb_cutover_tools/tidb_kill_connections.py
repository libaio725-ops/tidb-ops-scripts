#!/usr/bin/env python3
"""TiDB 集群连接清理脚本（逐节点直连 KILL TIDB，默认 Dry-Run 兼巡检）"""

import argparse
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import List, Set, Tuple

import pymysql
import yaml


def setup_logger() -> logging.Logger:
    Path("logs").mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    logger = logging.getLogger("tidb_kill")
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    for handler in (logging.StreamHandler(sys.stdout), logging.FileHandler(f"logs/kill_{ts}.log", encoding="utf-8")):
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    if os.getenv("TIDB_PASSWORD"):
        cfg["connection"]["password"] = os.getenv("TIDB_PASSWORD")
    return cfg


def get_conn(cfg: dict, host: str = None, port: int = None) -> pymysql.Connection:
    c = cfg["connection"]
    return pymysql.connect(
        host=host or c["host"], port=int(port or c["port"]),
        user=c["user"], password=c.get("password") or "",
        charset="utf8mb4", autocommit=True, connect_timeout=5,
    )


def get_tidb_nodes(cfg: dict, entry_conn: pymysql.Connection) -> List[str]:
    if cfg.get("tidb_nodes"):
        return cfg["tidb_nodes"]
    with entry_conn.cursor() as cur:
        cur.execute("SELECT INSTANCE FROM INFORMATION_SCHEMA.CLUSTER_INFO WHERE TYPE = 'tidb' ORDER BY INSTANCE")
        return [row[0] for row in cur.fetchall()]


def fetch_node_sessions(cfg: dict, node: str, whitelist: Set[str]) -> List[Tuple]:
    host, port = node.rsplit(":", 1)
    conn = get_conn(cfg, host=host, port=int(port))
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT ID, USER, HOST, DB, COMMAND, TIME, LEFT(IFNULL(INFO, ''), 60) "
                "FROM INFORMATION_SCHEMA.PROCESSLIST WHERE ID != CONNECTION_ID()"
            )
            return [r for r in cur.fetchall() if r[1] not in whitelist]
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="TiDB 集群连接清理工具")
    parser.add_argument("-c", "--config", default="config.yaml", help="配置文件路径")
    parser.add_argument("--execute", action="store_true", help="正式执行 Kill（默认 Dry-Run 兼巡检）")
    args = parser.parse_args()

    log = setup_logger()
    cfg = load_config(args.config)
    whitelist = set(cfg.get("whitelist_users") or []) | {"root"}
    c = cfg["connection"]
    log.info(f"连接集群: {c['host']}:{c['port']} (user={c['user']})")
    log.info(f"排除用户(白名单): {sorted(whitelist)}")

    entry_conn = get_conn(cfg)
    try:
        with entry_conn.cursor() as cur:
            cur.execute("SELECT VERSION()")
            version = cur.fetchone()[0]
        nodes = get_tidb_nodes(cfg, entry_conn)
        log.info(f"集群版本: {version}")
        log.info(f"模式: {'EXECUTE' if args.execute else 'DRY-RUN'}")
        log.info(f"发现 TiDB 节点: {nodes}")

        # 1. 采集全集群待清理会话
        node_targets = {}
        total = 0
        for node in nodes:
            sessions = fetch_node_sessions(cfg, node, whitelist)
            node_targets[node] = sessions
            total += len(sessions)
            log.info(f"节点 {node} -> 非白名单连接: {len(sessions)} 个")
            for pid, user, host, db, cmd, sec, info in sessions:
                log.info(f"  ID={pid} USER={user} HOST={host} DB={db} CMD={cmd} TIME={sec}s INFO={info}")

        if total == 0:
            log.info("全集群无非白名单活跃连接。")
            return

        if not args.execute:
            log.info(f"Dry-Run 结束（共 {total} 个待清理连接）。确认无误后请添加 --execute 参数。")
            return

        if input(f"\n[二次确认] 即将清理全集群 {total} 个非白名单连接，请输入 yes 继续: ").strip().lower() != "yes":
            log.info("已取消操作。")
            return

        # 2. 逐节点直连执行 KILL TIDB
        for node, sessions in node_targets.items():
            if not sessions:
                continue
            host, port = node.rsplit(":", 1)
            conn = get_conn(cfg, host=host, port=int(port))
            try:
                with conn.cursor() as cur:
                    for pid, user, *_ in sessions:
                        try:
                            cur.execute(f"KILL TIDB {int(pid)}")
                            log.info(f"  [OK] {node} -> KILL TIDB {pid} (user={user})")
                        except pymysql.MySQLError as e:
                            log.warning(f"  [WARN] {node} -> KILL TIDB {pid} 失败（可能已断开）: {e}")
            finally:
                conn.close()

        # 3. 全集群残留复查
        log.info("等待 2 秒后进行全集群残留连接复查...")
        time.sleep(2)
        with entry_conn.cursor() as cur:
            cur.execute(
                "SELECT INSTANCE, ID, USER, HOST, COMMAND, TIME "
                "FROM INFORMATION_SCHEMA.CLUSTER_PROCESSLIST"
            )
            remained = [r for r in cur.fetchall() if r[2] not in whitelist]

        if remained:
            log.warning(f"复查发现 {len(remained)} 个残留连接（可能为正在回滚的大事务或刚重连的空闲连接）:")
            for inst, pid, user, host, cmd, sec in remained:
                log.warning(f"  [{inst}] ID={pid} USER={user} HOST={host} CMD={cmd} TIME={sec}s")
        else:
            log.info("全集群复查通过：已无非白名单连接。")
    finally:
        entry_conn.close()


if __name__ == "__main__":
    main()