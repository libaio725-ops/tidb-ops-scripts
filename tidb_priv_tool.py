#!/usr/bin/env python3
import argparse
import getpass
import os
import re
from datetime import datetime
import pymysql


def get_conn(args):
    password = args.password or getpass.getpass("TiDB Password: ")
    return pymysql.connect(
        host=args.host,
        port=args.port,
        user=args.user,
        password=password,
        charset="utf8mb4",
        autocommit=True,
    )


def fetch_privileges(conn):
    """获取当前库所有账号/角色的标准化权限语句"""
    result = []
    with conn.cursor() as cur:
        cur.execute("SELECT User, Host FROM mysql.user ORDER BY User, Host")
        for user, host in cur.fetchall():
            acc = f"'{user}'@'{host}'"
            stmts = []

            cur.execute(f"SHOW CREATE USER {acc}")
            raw_create = cur.fetchone()[0]
            safe_create = re.sub(r"^CREATE USER\s+", "CREATE USER IF NOT EXISTS ", raw_create, count=1)
            stmts.append(f"{safe_create};")

            cur.execute(f"SHOW GRANTS FOR {acc}")
            for (grant_sql,) in cur.fetchall():
                stmts.append(f"{grant_sql};")

            cur.execute(
                "SELECT DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles "
                "WHERE USER=%s AND HOST=%s ORDER BY DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST",
                (user, host),
            )
            roles = cur.fetchall()
            if roles:
                role_list = ", ".join(f"'{ru}'@'{rh}'" for ru, rh in roles)
                stmts.append(f"SET DEFAULT ROLE {role_list} TO {acc};")

            result.append((acc, stmts))
    return result


def backup(conn, output_file):
    privs = fetch_privileges(conn)
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(f"-- TiDB 5.4 Privilege Backup at {datetime.now():%Y-%m-%d %H:%M:%S}\n\n")
        for acc, stmts in privs:
            f.write(f"-- Account: {acc}\n")
            f.write("\n".join(stmts) + "\n\n")

    os.chmod(output_file, 0o600)
    print(f"全量备份完成: {output_file} (共 {len(privs)} 个账号/角色)")


def restore(conn, input_file, dry_run=False):
    with open(input_file, "r", encoding="utf-8") as f:
        bak_stmts = [line.strip() for line in f if line.strip() and not line.strip().startswith("--")]

    if dry_run:
        cur_stmts = {s for _, stmts in fetch_privileges(conn) for s in stmts}
        bak_set = set(bak_stmts)

        to_add = [s for s in bak_stmts if s not in cur_stmts]
        extra = sorted(cur_stmts - bak_set)

        print(f"=== Dry-Run 权限比对 ({conn.host}:{conn.port}) ===")
        print(f"一致: {len(bak_set & cur_stmts)} 条 | 缺失(待恢复): {len(to_add)} 条 | 库中多出: {len(extra)} 条\n")
        for s in to_add:
            print(f"[+ 缺失] {s}")
        for s in extra:
            print(f"[- 多出] {s}")
        return

    confirm = input(
        f"已连接 {conn.host}:{conn.port}，确认执行 {len(bak_stmts)} 条恢复语句？(yes/no): "
    ).strip().lower()
    if confirm != "yes":
        print("已取消执行。")
        return

    with conn.cursor() as cur:
        for sql in bak_stmts:
            cur.execute(sql)
            print(f"[OK] {sql}")
    print(f"恢复完成，共执行 {len(bak_stmts)} 条语句。")


def main():
    parser = argparse.ArgumentParser(description="TiDB 5.4 权限全量备份与恢复工具")
    parser.add_argument("-H", "--host", default="127.0.0.1", help="TiDB 主机地址")
    parser.add_argument("-P", "--port", type=int, default=4000, help="TiDB 端口 (默认 4000)")
    parser.add_argument("-u", "--user", default="root", help="连接用户名")
    parser.add_argument("-p", "--password", help="密码（不传则交互式输入）")

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bak = sub.add_parser("backup", help="全量备份权限")
    p_bak.add_argument("-o", "--output", default=f"tidb_priv_{datetime.now():%Y%m%d_%H%M%S}.sql", help="输出 SQL 文件")

    p_res = sub.add_parser("restore", help="恢复权限")
    p_res.add_argument("-f", "--file", required=True, help="备份 SQL 文件路径")
    p_res.add_argument("--dry-run", action="store_true", help="连接数据库做权限比对，不实际执行")

    args = parser.parse_args()
    conn = get_conn(args)
    try:
        if args.cmd == "backup":
            backup(conn, args.output)
        elif args.cmd == "restore":
            restore(conn, args.file, args.dry_run)
    finally:
        conn.close()


if __name__ == "__main__":
    main()