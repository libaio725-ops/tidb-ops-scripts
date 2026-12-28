#!/usr/bin/env python3
"""TiDB 权限回收与回滚脚本（默认 Dry-Run）"""

import argparse
import logging
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Set, Tuple

import pymysql
import yaml


def setup_logger() -> logging.Logger:
    Path("logs").mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    logger = logging.getLogger("tidb_revoke")
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    for handler in (logging.StreamHandler(sys.stdout), logging.FileHandler(f"logs/revoke_{ts}.log", encoding="utf-8")):
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    return logger


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    if os.getenv("TIDB_PASSWORD"):
        cfg["connection"]["password"] = os.getenv("TIDB_PASSWORD")
    return cfg


def get_conn(cfg: dict) -> pymysql.Connection:
    c = cfg["connection"]
    return pymysql.connect(
        host=c["host"], port=int(c["port"]), user=c["user"], password=c.get("password") or "",
        charset="utf8mb4", autocommit=True, connect_timeout=5,
    )


def grant_to_revoke(grant_sql: str) -> Optional[str]:
    """将单条 SHOW GRANTS 语句转换为 REVOKE 语句（兼容普通权限与 RBAC 角色）"""
    sql = grant_sql.strip().rstrip(";")
    if re.match(r"^GRANT\s+USAGE\s+ON\s+\*\.\*", sql, re.I):
        return None

    # 1. 普通权限（含 ON 子句）
    if re.search(r"\s+ON\s+", sql, re.I):
        has_grant_opt = bool(re.search(r"\s+WITH\s+GRANT\s+OPTION$", sql, re.I))
        sql = re.sub(r"\s+WITH\s+GRANT\s+OPTION$", "", sql, flags=re.I)
        m = re.match(r"^GRANT\s+(.+?)\s+ON\s+(.+?)\s+TO\s+(.+)$", sql, re.I)
        if not m:
            raise ValueError(f"无法解析普通权限语句: {grant_sql}")
        privs, obj, grantee = m.groups()
        if has_grant_opt:
            privs = f"{privs}, GRANT OPTION"
        return f"REVOKE {privs} ON {obj} FROM {grantee}"

    # 2. RBAC 角色授权（无 ON 子句）
    sql = re.sub(r"\s+WITH\s+ADMIN\s+OPTION$", "", sql, flags=re.I)
    m = re.match(r"^GRANT\s+(.+?)\s+TO\s+(.+)$", sql, re.I)
    if not m:
        raise ValueError(f"无法解析角色授权语句: {grant_sql}")
    roles, grantee = m.groups()
    return f"REVOKE {roles} FROM {grantee}"


def confirm_execute(action: str) -> bool:
    return input(f"\n[二次确认] 即将正式执行「{action}」，请输入 yes 继续: ").strip().lower() == "yes"


def write_backup(grant_sections: List[Tuple[str, List[str]]], default_role_backups: List[str], log: logging.Logger) -> Path:
    """权限快照落盘并校验（失败直接中止），dry-run 与 execute 共用；按账号分组"""
    Path("backups").mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_file = Path(f"backups/rollback_grants_{ts}.sql")
    content = ["-- TiDB Grants Rollback Backup"]
    for acc, stmts in grant_sections:
        content += [f"-- Account: {acc}"] + stmts + [""]
    content += ["-- Default Roles"] + default_role_backups
    backup_file.write_text("\n".join(content) + "\n", encoding="utf-8")
    if not backup_file.is_file() or backup_file.stat().st_size == 0:
        log.error("备份文件写入校验失败，已中止操作！")
        sys.exit(1)
    log.info(f"权限快照已备份至: {backup_file}")
    return backup_file


def run_rollback(conn: pymysql.Connection, sql_file: str, execute: bool, log: logging.Logger):
    path = Path(sql_file)
    if not path.is_file():
        log.error(f"回滚文件不存在: {sql_file}")
        sys.exit(1)

    stmts = []  # (账号标签, SQL)，账号取自备份文件的 -- Account: 分段头
    acc = None
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("-- Account:"):
            acc = s[len("-- Account:"):].strip()
            continue
        if s.startswith("-- Default Roles"):
            acc = None
            continue
        if s.startswith("--"):
            continue
        stmts.append((acc, s.rstrip(";")))
    log.info(f"模式: {'EXECUTE' if execute else 'DRY-RUN'}")
    log.info(f"回滚文件: {sql_file} (共 {len(stmts)} 条 SQL)")
    for acc, sql in stmts:
        log.info(f"  [ROLLBACK] [{acc or '默认角色'}] {sql};")

    if not execute:
        log.info("Dry-Run 结束，未执行任何变更。确认无误后请添加 --execute 参数。")
        return
    if not confirm_execute(f"回滚 {len(stmts)} 条权限语句"):
        log.info("已取消操作。")
        return

    with conn.cursor() as cur:
        for acc, sql in stmts:
            cur.execute(sql)
            log.info(f"  [OK] [{acc or '默认角色'}] {sql};")
    log.info("权限回滚完成。")


def run_revoke(conn: pymysql.Connection, whitelist: Set[str], execute: bool, log: logging.Logger):
    with conn.cursor() as cur:
        # 1. 识别已分配的 Role，避免误操作 Role 本身
        cur.execute("SELECT DISTINCT FROM_USER, FROM_HOST FROM mysql.role_edges")
        roles = {(r[0], r[1]) for r in cur.fetchall()}

        # 2. 筛选目标业务账号
        cur.execute("SELECT User, Host FROM mysql.user ORDER BY User, Host")
        targets = []
        for user, host in cur.fetchall():
            if user in whitelist:
                continue
            if (user, host) in roles:
                log.info(f"跳过 RBAC 角色: '{user}'@'{host}'")
                continue
            targets.append((user, host))

        if not targets:
            log.info("未发现需要回收权限的非白名单账号。")
            return

        # 3. 采集权限快照、默认角色与待执行的 REVOKE 语句（按账号分组）
        grant_sections, revoke_sections, default_role_backups = [], [], []
        for user, host in targets:
            acc = f"'{user}'@'{host}'"
            acct_grants, acct_revokes = [], []
            cur.execute("SHOW GRANTS FOR %s@%s", (user, host))
            for (grant_sql,) in cur.fetchall():
                acct_grants.append(f"{grant_sql};")
                rev = grant_to_revoke(grant_sql)
                if rev:
                    acct_revokes.append(rev)
            grant_sections.append((acc, acct_grants))
            revoke_sections.append((acc, acct_revokes))

            cur.execute(
                "SELECT DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles "
                "WHERE USER=%s AND HOST=%s", (user, host)
            )
            def_roles = [f"'{r[0]}'@'{r[1]}'" for r in cur.fetchall()]
            if def_roles:
                default_role_backups.append(f"SET DEFAULT ROLE {', '.join(def_roles)} TO {acc};")

    total_grants = sum(len(s) for _, s in grant_sections)
    total_revokes = sum(len(s) for _, s in revoke_sections)
    log.info(f"模式: {'EXECUTE' if execute else 'DRY-RUN'}")
    log.info(f"目标账号: {len(targets)} 个")
    log.info(f"待执行 REVOKE: {total_revokes} 条")
    for acc, revs in revoke_sections:
        if not revs:
            log.info(f"  账号 {acc}: 仅 USAGE，无需回收")
            continue
        log.info(f"  账号 {acc}: 待回收 {len(revs)} 条")
        for sql in revs:
            log.info(f"    [REVOKE] {sql};")

    if not execute:
        log.info(f"（将备份 {total_grants} 条 GRANT + {len(default_role_backups)} 条 DEFAULT ROLE）")
        write_backup(grant_sections, default_role_backups, log)
        log.info("Dry-Run 结束，未执行任何变更（备份快照已落盘）。确认无误后请添加 --execute 参数。")
        return
    if not confirm_execute(f"回收 {len(targets)} 个账号的权限"):
        log.info("已取消操作。")
        return

    # 4. 备份落盘并校验（失败直接中止）
    write_backup(grant_sections, default_role_backups, log)

    # 5. 执行回收
    with conn.cursor() as cur:
        for acc, revs in revoke_sections:
            for sql in revs:
                cur.execute(sql)
                log.info(f"  [OK] [{acc}] {sql};")

        # 6. 等待各节点自动同步权限缓存后双重复核（无需 FLUSH PRIVILEGES）
        log.info("等待 2 秒同步集群权限缓存，开始复核...")
        time.sleep(2)
        residual = []
        for user, host in targets:
            cur.execute("SHOW GRANTS FOR %s@%s", (user, host))
            left_grants = [r[0] for r in cur.fetchall() if grant_to_revoke(r[0]) is not None]
            cur.execute("SELECT COUNT(*) FROM mysql.role_edges WHERE TO_USER=%s AND TO_HOST=%s", (user, host))
            left_roles = cur.fetchone()[0]
            if left_grants or left_roles:
                residual.append((f"'{user}'@'{host}'", left_grants, left_roles))

    if residual:
        log.warning(f"复核告警！以下 {len(residual)} 个账号仍有权限/角色残留:")
        for acct, lg, lr in residual:
            log.warning(f"  {acct} -> 残留权限: {lg}, 残留角色数: {lr}")
    else:
        log.info("双重复核通过：所有目标账号仅剩 USAGE 权限且已剥离所有 RBAC 角色。")


def main():
    parser = argparse.ArgumentParser(description="TiDB 权限回收与回滚工具")
    parser.add_argument("-c", "--config", default="config.yaml", help="配置文件路径")
    parser.add_argument("--execute", action="store_true", help="正式执行（默认 Dry-Run）")
    parser.add_argument("--rollback", metavar="SQL_FILE", help="指定备份 SQL 文件执行回滚")
    args = parser.parse_args()

    log = setup_logger()
    cfg = load_config(args.config)
    whitelist = set(cfg.get("whitelist_users") or []) | {"root"}
    c = cfg["connection"]
    log.info(f"连接集群: {c['host']}:{c['port']} (user={c['user']})")
    if not args.rollback:
        log.info(f"排除用户(白名单): {sorted(whitelist)}")

    conn = get_conn(cfg)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT VERSION()")
            version = cur.fetchone()[0]
        log.info(f"集群版本: {version}")
        if args.rollback:
            run_rollback(conn, args.rollback, args.execute, log)
        else:
            run_revoke(conn, whitelist, args.execute, log)
    finally:
        conn.close()


if __name__ == "__main__":
    main()