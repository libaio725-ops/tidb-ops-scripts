#!/usr/bin/env python3
import argparse
import getpass
import os
import re
from datetime import datetime
import pymysql


def get_conn(args):
    password = args.password or getpass.getpass("Password: ")
    return pymysql.connect(
        host=args.host,
        port=args.port,
        user=args.user,
        password=password,
        charset="utf8mb4",
        autocommit=True,
    )


def grant_to_revoke(grant_sql):
    """将 SHOW GRANTS 的单条输出转换为对应的回收语句，无需回收时返回 None"""
    s = grant_sql.strip().rstrip(";")
    with_grant = bool(re.search(r"\s+WITH\s+GRANT\s+OPTION$", s, re.IGNORECASE))
    if with_grant:
        s = re.sub(r"\s+WITH\s+GRANT\s+OPTION$", "", s, flags=re.IGNORECASE)

    # 权限授予: GRANT <privs> ON <scope> TO <acc>
    m = re.match(r"^GRANT\s+(.+?)\s+ON\s+(.+?)\s+TO\s+(.+)$", s, re.IGNORECASE)
    if m:
        privs, scope, acc = m.groups()
        if privs.strip().upper() == "USAGE":
            return None  # USAGE 为无权限占位，无需回收
        if with_grant:
            privs += ", GRANT OPTION"
        return f"REVOKE {privs} ON {scope} FROM {acc}"

    # 角色授予: GRANT <roles> TO <acc>
    m = re.match(r"^GRANT\s+(.+?)\s+TO\s+(.+)$", s, re.IGNORECASE)
    if m:
        roles, acc = m.groups()
        return f"REVOKE {roles} FROM {acc}"

    return None


def fetch_privileges(conn):
    """获取当前库所有账号/角色的创建语句、权限语句及对应回收语句"""
    result = []
    with conn.cursor() as cur:
        cur.execute("SELECT User, Host FROM mysql.user ORDER BY User, Host")
        for user, host in cur.fetchall():
            acc = f"'{user}'@'{host}'"

            cur.execute(f"SHOW CREATE USER {acc}")
            raw_create = cur.fetchone()[0]
            create_stmt = re.sub(r"^CREATE USER\s+", "CREATE USER IF NOT EXISTS ", raw_create, count=1) + ";"

            priv_stmts = []
            revoke_stmts = []
            cur.execute(f"SHOW GRANTS FOR {acc}")
            for (grant_sql,) in cur.fetchall():
                priv_stmts.append(f"{grant_sql};")
                revoke_sql = grant_to_revoke(grant_sql)
                if revoke_sql:
                    revoke_stmts.append(f"{revoke_sql};")

            cur.execute(
                "SELECT DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles "
                "WHERE USER=%s AND HOST=%s ORDER BY DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST",
                (user, host),
            )
            roles = cur.fetchall()
            if roles:
                role_list = ", ".join(f"'{ru}'@'{rh}'" for ru, rh in roles)
                priv_stmts.append(f"SET DEFAULT ROLE {role_list} TO {acc};")

            # 回收顺序与授予相反；有默认角色时先关闭默认角色再回收
            revoke_stmts = list(reversed(revoke_stmts))
            if roles:
                revoke_stmts.insert(0, f"SET DEFAULT ROLE NONE TO {acc};")

            result.append((acc, create_stmt, priv_stmts, revoke_stmts))
    return result


def backup(conn):
    privs = fetch_privileges(conn)
    ts = f"{datetime.now():%Y-%m-%d}"
    prefix = f"priv_{datetime.now():%Y%m%d}"
    users_file = f"{prefix}_users.sql"
    grants_file = f"{prefix}_grants.sql"
    revokes_file = f"{prefix}_revokes.sql"

    with open(users_file, "w", encoding="utf-8") as fu, open(grants_file, "w", encoding="utf-8") as fg, open(revokes_file, "w", encoding="utf-8") as fr:
        fu.write(f"--  Users Backup at {ts}\n\n")
        fg.write(f"--  Grants Backup at {ts}\n\n")
        fr.write(f"--  Revokes (对应 Grants 的回收语句) at {ts}\n")
        fr.write("-- 注意: REVOKE 为精确匹配，目标端不存在对应授权时会报错 (ERROR 1141)，执行前请先核对\n\n")

        for acc, create_stmt, priv_stmts, revoke_stmts in privs:
            fu.write(f"-- Account: {acc}\n{create_stmt}\n\n")
            fg.write(f"-- Account: {acc}\n" + "\n".join(priv_stmts) + "\n\n")
            fr.write(f"-- Account: {acc}\n" + "\n".join(revoke_stmts) + "\n\n")

    os.chmod(users_file, 0o600)
    os.chmod(grants_file, 0o600)
    os.chmod(revokes_file, 0o600)
    print(f"全量备份完成 (共 {len(privs)} 个账号/角色):\n  用户文件: {users_file}\n  权限文件: {grants_file}\n  回收文件: {revokes_file}")


def restore(conn, input_files, dry_run=False):
    bak_stmts = []
    for path in input_files:
        with open(path, "r", encoding="utf-8") as f:
            bak_stmts.extend(
                line.strip() for line in f if line.strip() and not line.strip().startswith("--")
            )

    # 1. 根据传入文件包含的语句类型，动态比对当前库状态
    has_users = any(s.upper().startswith("CREATE USER ") for s in bak_stmts)
    has_grants = any(not s.upper().startswith("CREATE USER ") for s in bak_stmts)

    cur_stmts = set()
    for _, create_stmt, priv_stmts, _ in fetch_privileges(conn):
        if has_users:
            cur_stmts.add(create_stmt)
        if has_grants:
            cur_stmts.update(priv_stmts)

    bak_set = set(bak_stmts)
    to_add = [s for s in bak_stmts if s not in cur_stmts]
    extra = sorted(cur_stmts - bak_set)

    scope = " + ".join(
        label for flag, label in [(has_users, "用户"), (has_grants, "权限")] if flag
    )
    print(f"=== 权限比对 [{scope}] ({conn.host}:{conn.port}) ===")
    print(f"一致: {len(bak_set & cur_stmts)} 条 | 缺失(待恢复): {len(to_add)} 条 | 库中多出: {len(extra)} 条\n")

    for s in to_add:
        print(f"[+ 缺失] {s}")
    if dry_run:
        for s in extra:
            print(f"[- 多出] {s}")
        return

    # 2. 正式恢复：无缺失则直接结束，有缺失则确认后仅执行缺失项
    if not to_add:
        print("当前库已包含备份中的所有条目，无需执行恢复。")
        return

    confirm = input(
        f"\n确认在 {conn.host}:{conn.port} 执行以上 {len(to_add)} 条缺失语句？(yes/no): "
    ).strip().lower()
    if confirm != "yes":
        print("已取消执行。")
        return

    with conn.cursor() as cur:
        for sql in to_add:
            cur.execute(sql)
            print(f"[OK] {sql}")
    print(f"恢复完成，共执行 {len(to_add)} 条语句。")


def main():
    parser = argparse.ArgumentParser(description="权限全量备份与恢复工具")
    parser.add_argument("-H", "--host", default="127.0.0.1", help="主机地址")
    parser.add_argument("-P", "--port", type=int, default=4000, help="端口 (默认 4000)")
    parser.add_argument("-u", "--user", default="root", help="连接用户名")
    parser.add_argument("-p", "--password", help="密码（不传则交互式输入）")

    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("backup", help="全量备份用户与权限（输出两个文件）")

    p_res = sub.add_parser("restore", help="恢复用户或权限")
    p_res.add_argument("-f", "--files", nargs="+", required=True, help="一个或多个备份 SQL 文件路径")
    p_res.add_argument("--dry-run", action="store_true", help="仅做权限比对，不实际执行")

    args = parser.parse_args()
    conn = get_conn(args)
    try:
        if args.cmd == "backup":
            backup(conn)
        elif args.cmd == "restore":
            restore(conn, args.files, args.dry_run)
    finally:
        conn.close()


if __name__ == "__main__":
    main()