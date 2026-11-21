#!/usr/bin/env python3
"""
cred_probe.py --endpoint http://127.0.0.1:18087/cloud-cred [--out out-cred]

云凭据边界只读探针（stdlib only）：面向靶场的 mock STS/OSS 端点做
身份确认 + ≤2 个只读枚举，输出「凭据有效 + 可列边界」判定。
凭据经环境变量 CRED_PROBE_TOKEN 传入，任何输出只打印前 8 位脱敏前缀。
"""
import argparse, json, os, sys, urllib.request


def get(url, token):
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore")
    except Exception as e:
        return 0, str(e)


def mask(tok):
    return (tok[:8] + "…") if len(tok) > 8 else "(short)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", required=True, help="mock cloud endpoint base URL")
    ap.add_argument("--token", default="", help="token 直接传入（靶场用）；生产用环境变量 CRED_PROBE_TOKEN")
    ap.add_argument("--out", default="out-cred")
    args = ap.parse_args()
    token = args.token or os.environ.get("CRED_PROBE_TOKEN", "")
    base = args.endpoint.rstrip("/")
    findings = []

    findings.append({"check": "凭据存在性", "verdict": "HIT" if token else "MISS",
                     "evidence": "token=" + (mask(token) if token else "(unset)")})
    if not token:
        hits = 0
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
            json.dump({"target": args.endpoint, "findings": findings, "hits": hits}, f, ensure_ascii=False, indent=1)
        print("MISS 凭据存在性 - token 未设置")
        return 1

    # 1) 身份确认（单次）
    st, body = get(base + "/whoami", token)
    ident = ""
    try:
        ident = json.loads(body).get("account", "")
    except Exception:
        pass
    findings.append({"check": "身份确认(whoami)", "verdict": "HIT" if (st == 200 and ident) else "AUTH",
                     "evidence": "status=%d account=%s token=%s" % (st, ident or body[:60], mask(token))})

    # 2) 只读边界：list-buckets / list-instances 各 1 次
    st, body = get(base + "/list-buckets", token)
    try:
        buckets = json.loads(body).get("buckets", [])
    except Exception:
        buckets = []
    findings.append({"check": "对象存储边界(list-buckets)", "verdict": "HIT" if (st == 200 and buckets) else ("AUTH" if st in (401, 403) else "MISS"),
                     "evidence": "status=%d buckets=%s" % (st, ",".join(b[:12] for b in buckets[:5]) or body[:60])})

    st, body = get(base + "/list-instances", token)
    try:
        instances = json.loads(body).get("instances", [])
    except Exception:
        instances = []
    findings.append({"check": "计算边界(list-instances)", "verdict": "HIT" if (st == 200 and instances) else ("AUTH" if st in (401, 403) else "MISS"),
                     "evidence": "status=%d instances=%s" % (st, ",".join(i[:12] for i in instances[:5]) or body[:60])})

    hits = sum(1 for f in findings if f["verdict"] == "HIT")
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"target": args.endpoint, "findings": findings, "hits": hits}, f, ensure_ascii=False, indent=1)
    for f in findings:
        print(f["verdict"] + " " + f["check"] + " - " + f["evidence"][:140])
    print("SUMMARY hits=%d/%d" % (hits, len(findings)))
    return 0 if hits >= 3 else 1


if __name__ == "__main__":
    sys.exit(main())
