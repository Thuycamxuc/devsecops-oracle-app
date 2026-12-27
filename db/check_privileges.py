import csv, os, sys, oracledb

def main():
    expected = set()
    with open("db/expected_privileges.csv") as f:
        for row in csv.DictReader(f):
            expected.add((row["grantee"], row["privilege_type"], row["privilege"], row["table_name"]))

    conn = oracledb.connect(
        user=os.environ.get("ORACLE_ADMIN_USER", "system"),
        password=os.environ["ORACLE_ADMIN_PASS"],
        dsn=os.environ.get("DB_DSN", "192.168.2.131:1521/FREEPDB1")
    )
    cur = conn.cursor()
    actual = set()
    cur.execute("SELECT grantee, 'SYS', privilege, '' FROM dba_sys_privs WHERE grantee IN ('APP_RUNTIME','APP_READONLY','APP_DEPLOY')")
    for r in cur.fetchall(): actual.add((r[0], r[1], r[2], r[3] or ""))
    cur.execute("SELECT grantee, 'TAB', privilege, table_name FROM dba_tab_privs WHERE grantee IN ('APP_RUNTIME','APP_READONLY','APP_DEPLOY') AND owner='APP_OWNER'")
    for r in cur.fetchall(): actual.add((r[0], r[1], r[2], r[3] or ""))
    cur.close(); conn.close()

    extra = actual - expected
    if extra:
        print("FAIL - Phat hien quyen thua ngoai ma tran:", extra)
        sys.exit(1)
    print(f"PASS - Ma tran quyen Oracle khop hoan toan ({len(actual)} quyen hop le).")

if __name__ == "__main__":
    main()
