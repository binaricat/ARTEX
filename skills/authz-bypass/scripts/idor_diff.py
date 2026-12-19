#!/usr/bin/env python3
"""
idor_diff.py --acc-a "Cookie: session=AAA" --acc-b "Cookie: session=BBB"
             --url "https://host/api/order/{id}" --ids 1001,1002,1003
             [--body-json '{"orderId": {ID}}'] [--method GET] [--field user_id]
             [--rate 10] [--timeout 10] [-H "K: V"...] [--out OUTDIR]

参考模板 —— 非通用成品。执行前复制到 OUTDIR 并按目标调整：认证头形态、对象 ID、
判定字段。stdlib only；TLS 校验默认关闭。双账号互换访问对象并做字段级 diff，
输出命中矩阵 JSON。默认 10 req/s。
"""
import argparse, json, os, ssl, time, urllib.error, urllib.parse, urllib.request

CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE
UA = "Mozilla/5.0 (idor-diff)"

class Limiter:
    def __init__(self, rate):
        self.min_gap = 1.0 / max(rate, 0.1)
        self.last = 0.0
    def wait(self):
        gap = time.time() - self.last
        if gap < self.min_gap:
            time.sleep(self.min_gap - gap)
        self.last = time.time()

def send(url, method, headers, body, timeout, limiter):
    limiter.wait()
    data = body.encode() if body is not None else None
    req = urllib.request.Request(url, data=data if method != "GET" else None, method=method)
    req.add_header("User-Agent", UA)
    for k, v in headers.items():
        req.add_header(k, v)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
            b = r.read()
            return {"status": r.status, "ms": int((time.time()-t0)*1000),
                    "body": b.decode("utf-8", "ignore")}
    except urllib.error.HTTPError as e:
        b = e.read()
        return {"status": e.code, "ms": int((time.time()-t0)*1000),
                "body": b.decode("utf-8", "ignore")}
    except Exception as e:
        return {"status": 0, "ms": int((time.time()-t0)*1000), "body": "", "err": str(e)}

def parse_headers(pairs, extra):
    h = {}
    for s in list(pairs) + list(extra):
        k, _, v = s.partition(":")
        h[k.strip()] = v.strip()
    return h

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--acc-a", required=True, help='header string for account A, e.g. "Cookie: s=x"')
    ap.add_argument("--acc-b", required=True, help='header string for account B')
    ap.add_argument("--url", required=True, help='URL template, use {ID} placeholder')
    ap.add_argument("--ids", help="comma-separated object ids owned by A")
    ap.add_argument("--ids-file", help="file with one id per line")
    ap.add_argument("--body-json", help='JSON template with {ID} placeholder (uses POST)')
    ap.add_argument("--method", default="GET", choices=["GET", "POST", "PUT"])
    ap.add_argument("--field", help="response field to compare (dotted path ok, e.g. data.owner_id)")
    ap.add_argument("--rate", type=float, default=10.0)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("-H", action="append", default=[])
    ap.add_argument("--out", default="idor-out")
    args = ap.parse_args()

    if args.body_json and args.method == "GET":
        args.method = "POST"
    ids = []
    if args.ids:
        ids = [x.strip() for x in args.ids.split(",") if x.strip()]
    elif args.ids_file:
        with open(args.ids_file, encoding="utf-8") as f:
            ids = [line.strip() for line in f if line.strip()]
    if not ids:
        raise SystemExit("no object ids given")

    ha = parse_headers([args.acc_a], args.H)
    hb = parse_headers([args.acc_b], args.H)
    hnone = dict(args.H)
    limiter = Limiter(args.rate)

    def fetch(acc_headers, oid):
        q = urllib.parse.quote(str(oid), safe="")
        url = args.url.replace("{ID}", q).replace("{id}", q)
        body = args.body_json.replace("{ID}", str(oid)).replace("{id}", str(oid)) if args.body_json else None
        return send(url, args.method, acc_headers, body, args.timeout, limiter)

    def pick(r):
        if not args.field or not r["body"]:
            return None
        try:
            obj = json.loads(r["body"])
        except Exception:
            return None
        cur = obj
        for part in args.field.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        return cur

    matrix = []
    print("id | A(own) | B(other) | none | verdict")
    for oid in ids:
        ra = fetch(ha, oid)
        rb = fetch(hb, oid)
        rn = fetch(hnone, oid)
        va = pick(ra) or ra["body"][:120]
        vb = pick(rb) or rb["body"][:120]
        same_body = rb["status"] == 200 and ra["status"] == 200 and rb["body"] == ra["body"]
        hit = rb["status"] == 200 and rn["status"] != 200 and (va != vb or same_body)
        verdict = "IDOR-HIT" if hit else ("check" if rb["status"] == 200 else "denied")
        row = {"id": oid,
               "a": {"status": ra["status"], "value": str(va)[:200]},
               "b": {"status": rb["status"], "value": str(vb)[:200]},
               "noauth": {"status": rn["status"]},
               "same_body": same_body,
               "verdict": verdict}
        matrix.append(row)
        print(oid, ra["status"], rb["status"], rn["status"], verdict)

    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, "matrix.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"url": args.url, "field": args.field, "matrix": matrix}, f,
                  ensure_ascii=False, indent=2)
    hits = sum(1 for x in matrix if x["verdict"] == "IDOR-HIT")
    print("hits:", hits, "report:", path)

if __name__ == "__main__":
    main()