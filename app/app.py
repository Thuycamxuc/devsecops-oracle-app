import os, json, uuid, logging
from flask import Flask, request, jsonify
import oracledb

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(message)s")

def get_db_conn(req_id):
    user = os.environ["DB_USER"]
    password = os.environ["DB_PASS"]
    dsn = os.environ.get("DB_DSN", "192.168.2.131:1521/FREEPDB1")
    conn = oracledb.connect(user=user, password=password, dsn=dsn)
    conn.client_identifier = req_id
    return conn

@app.route("/health")
def health():
    return jsonify({"status": "ok"})

@app.route("/employees")
def list_employees():
    req_id = request.headers.get("X-Request-ID", f"req-{uuid.uuid4().hex[:8]}")
    name = request.args.get("name", "")
    conn = get_db_conn(req_id)
    cur = conn.cursor()
    cur.execute(
        "SELECT emp_id, full_name, department FROM app_owner.employees WHERE full_name LIKE :kw",
        {"kw": f"%{name}%"}
    )
    rows = [{"emp_id": r[0], "full_name": r[1], "department": r[2]} for r in cur.fetchall()]
    cur.close()
    conn.close()
    logging.info(json.dumps({"request_id": req_id, "endpoint": "/employees", "status": 200, "rows": len(rows)}))
    return jsonify({"request_id": req_id, "data": rows})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

def unsafe_query_demo(cur, kw):
    cur.execute(f"SELECT * FROM app_owner.employees WHERE full_name = '{kw}'")
