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


def backup(conn, output_file):
    with conn.cursor() as cur:
        cur.execute("SELECT User, Host FROM mysql.user ORDER BY User, Host")
        users = cur.fetchall()

        with open(output_file, "w", encoding="utf-8") as f:
            f.write(f"-- TiDB 5.4 Privilege Backup at {datetime.now():%Y-%m-%d %H:%M:%S}\n\n")

            for user, host in users:
                acc = f"'{user}'@'{host}'"
                f.write(f"-- Account: {acc}\n")

                # 1. 导出账号/角色定义
                cur.execute(f"SHOW CREATE USER {acc}")
                raw_create = cur.fetchone()[0]
                safe_create = re.sub(r"^CREATE USER\s+", "CREATE USER IF NOT EXISTS ", raw_create, count=1)
                f.write(f"{safe_create};\n")

                # 2. 导出静态权限、动态权限及角色授予
                cur.execute(f"SHOW GRANTS FOR {acc}")
                for (grant_sql,) in cur.fetchall():
                    f.write(f"{grant_sql};\n")

                # 3. 导出默认激活角色
                cur.execute(
                    "SELECT DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles "
                    "WHERE USER=%s AND HOST=%s",
                    (user, host),
                )
                roles = cur.fetchall()
                if roles:
                    role_list = ", ".join(f"'{ru}'@'{rh}'" for ru, rh in roles)
                    f.write(f"SET DEFAULT ROLE {role_list} TO {acc};\n")

                f.write("\n")

    os.chmod(output_file, 0o600)
    print(f"全量备份完成: {output_file} (共 {len(users)} 个账号/角色)")


def restore(conn, input_file, dry_run=False):
    with open(input_file, "r", encoding="utf-8") as f:
        stmts = [line.strip() for line in f if line.strip() and not line.strip().startswith("--")]

    with conn.cursor() as cur:
        for sql in stmts:
            if dry_run:
                print(f"[DRY-RUN] {sql}")
            else:
                cur.execute(sql)
                print(f"[OK] {sql}")

    print(f"{'预演' if dry_run else '恢复'}完成，共处理 {len(stmts)} 条语句。")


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
    p_res.add_argument("--dry-run", action="store_true", help="仅打印将要执行的 SQL，不实际落库")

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