import json, os, sys, time, yaml, requests
from datetime import date

LOKI_URL = os.environ.get("LOKI_URL", "http://192.168.2.132:3100/loki/api/v1/push")

def push_loki(decision_obj):
    try:
        payload = {"streams": [{"stream": {"job": "security-gate", "decision": decision_obj["decision"], "gate": decision_obj["gate"]},
                                "values": [[str(int(time.time() * 1e9)), json.dumps(decision_obj)]]}]}
        requests.post(LOKI_URL, json=payload, timeout=5)
    except Exception as e:
        print("Canh bao: Khong day duoc log sang Loki:", e)

def load_json_fail_closed(path):
    if not os.path.exists(path):
        raise RuntimeError(f"Thieu bao cao bat buoc: {path}")
    with open(path) as f:
        return json.load(f)

def main():
    gate = sys.argv[1]
    policy = yaml.safe_load(open(".security/policy.yml")).get(gate, {})
    ex_data = yaml.safe_load(open(".security/exceptions.yml")).get("exceptions", []) or []
    active_ex = {e["id"] for e in ex_data if date.fromisoformat(e["expires"]) >= date.today()}
    reasons = []

    try:
        if gate == "gate-1":
            gl = load_json_fail_closed("reports/gitleaks.json")
            if isinstance(gl, list) and len(gl) > policy.get("gitleaks_max", 0):
                reasons.append(f"Gitleaks phat hien {len(gl)} bi mat trong ma nguon")
            sg = load_json_fail_closed("reports/semgrep.json")
            sg_errs = [r for r in sg.get("results", []) if r.get("extra", {}).get("severity") == "ERROR" and r.get("check_id") not in active_ex]
            if len(sg_errs) > policy.get("semgrep_error_max", 0):
                reasons.append(f"Semgrep phat hien {len(sg_errs)} loi nghiem trong")
            osv = load_json_fail_closed("reports/osv.json")
            osv_cnt = sum(len(p.get("vulnerabilities", [])) for res in osv.get("results", []) for p in res.get("packages", []))
            if osv_cnt > policy.get("osv_high_max", 0):
                reasons.append(f"OSV-Scanner phat hien {osv_cnt} lo hong thu vien")
        elif gate == "gate-2":
            tv = load_json_fail_closed("reports/trivy.json")
            vulns = [v for res in tv.get("Results", []) for v in (res.get("Vulnerabilities") or [])
                     if v.get("Severity") in ("HIGH", "CRITICAL") and v.get("VulnerabilityID") not in active_ex]
            if len(vulns) > policy.get("trivy_high_critical_max", 0):
                reasons.append(f"Trivy phat hien {len(vulns)} lo hong HIGH/CRITICAL")
        elif gate == "gate-3":
            zp = load_json_fail_closed("reports/zap.json")
            alerts = [a for s in zp.get("site", []) for a in s.get("alerts", []) if a.get("riskcode") == "3"]
            if len(alerts) > policy.get("zap_high_max", 0):
                reasons.append(f"OWASP ZAP phat hien {len(alerts)} canh bao muc High")
    except Exception as e:
        reasons.append(f"Fail-closed (loi cong cu/thieu bao cao): {e}")

    decision = "BLOCK" if reasons else "PASS"
    out = {
        "gate": gate, "decision": decision, "reasons": reasons,
        "commit": os.environ.get("GITHUB_SHA", "local")[:7],
        "run_id": os.environ.get("GITHUB_RUN_ID", "local")
    }
    os.makedirs("reports", exist_ok=True)
    with open(f"reports/decision-{gate}.json", "w") as f:
        json.dump(out, f, indent=2)
    push_loki(out)
    print(json.dumps(out, indent=2))
    if decision == "BLOCK":
        sys.exit(1)

if __name__ == "__main__":
    main()
