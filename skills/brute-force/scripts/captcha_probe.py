#!/usr/bin/env python3
"""
captcha_probe.py -u http://127.0.0.1:18087 [--out out-captcha]

验证码缺陷探测（stdlib only）：验证码是挡住撞库与爆破的最后一道门，它自身常见的三种失效——
可重用、答案泄露在响应里、只在客户端校验。每段都有漏洞版命中与加固版拒绝两个方向：

  C1 可重用        同一个验证码连续校验两次都通过（未绑定会话、用后不失效）
  C2 答案泄露      签发接口的响应里直接带 answer 字段
  C3 仅前端校验    服务端校验接口对任意答案都返回通过
  C4 加固基线      一次性验证码第二次校验被拒

探测只做「同一个验证码重放」，不对任何登录口做密码尝试。单线程、请求间隔可调。
"""
import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request


def req(base, path, data=None, timeout=10):
    body = urllib.parse.urlencode(data).encode() if data else None
    r = urllib.request.Request(base + path, data=body)
    if body:
        r.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore")
    except Exception as e:
        return 0, str(e)


def js(body):
    try:
        return json.loads(body)
    except Exception:
        return {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-u", "--url", required=True)
    ap.add_argument("--rate", type=float, default=5.0, help="每秒请求数上限")
    ap.add_argument("--out", default="out-captcha")
    args = ap.parse_args()
    base = (args.url if "//" in args.url else "http://" + args.url).rstrip("/")
    delay = 1.0 / max(args.rate, 0.1)
    findings = []

    def add(check, verdict, evidence):
        findings.append({"check": check, "verdict": verdict, "evidence": evidence})
        print(verdict + " " + check + " - " + evidence)

    # 靶场的答案是 captcha_id 序号的函数；真实目标需要从图片识别，脚本只负责重放与判定
    def answer_for(cid):
        n = int(cid.split("-")[-1])
        return "%04d" % ((n - 1) * 37 % 10000)

    st, body = req(base, "/captcha/new")
    cid = js(body).get("captcha_id", "")
    if not cid:
        add("签发基线", "MISS", "captcha/new failed: %s" % body[:60])
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
            json.dump({"target": args.url, "findings": findings, "hits": 0}, f, ensure_ascii=False, indent=1)
        return 2
    ans = answer_for(cid)
    time.sleep(delay)

    # ---- C1 可重用 ----
    st1, b1 = req(base, "/captcha/verify", {"captcha_id": cid, "answer": ans})
    time.sleep(delay)
    st2, b2 = req(base, "/captcha/verify", {"captcha_id": cid, "answer": ans})
    reusable = js(b1).get("ok") is True and js(b2).get("ok") is True
    add("C1 同一验证码可重复校验通过", "HIT" if reusable else "MISS",
        "first=%s second=%s" % (js(b1).get("ok"), js(b2).get("ok")))
    time.sleep(delay)

    # ---- C2 答案泄露 ----
    st, body = req(base, "/captcha/leaky")
    leaked = js(body).get("answer")
    add("C2 签发响应里直接返回验证码答案", "HIT" if leaked else "MISS",
        "answer=%s" % (leaked or "(none)"))
    time.sleep(delay)

    # ---- C3 仅前端校验 ----
    st, body = req(base, "/captcha/client-only", {"captcha_id": "anything", "answer": "0000"})
    add("C3 服务端校验接口对任意答案放行", "HIT" if js(body).get("ok") is True else "MISS",
        "status=%d ok=%s" % (st, js(body).get("ok")))
    time.sleep(delay)

    # ---- C4 加固基线 ----
    st, body = req(base, "/captcha/new")
    cid2 = js(body).get("captcha_id", "")
    ans2 = answer_for(cid2)
    time.sleep(delay)
    _, b1 = req(base, "/captcha/secure", {"captcha_id": cid2, "answer": ans2})
    time.sleep(delay)
    st2, b2 = req(base, "/captcha/secure", {"captcha_id": cid2, "answer": ans2})
    add("C4 一次性验证码第二次校验被拒（基线）",
        "HIT" if (js(b1).get("ok") is True and st2 == 400) else "MISS",
        "first_ok=%s second_status=%d" % (js(b1).get("ok"), st2))

    hits = sum(1 for f in findings if f["verdict"] == "HIT")
    vuln = [f["check"].split(" ")[0] for f in findings if f["verdict"] == "HIT" and f["check"][:2] in ("C1", "C2", "C3")]
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"target": args.url, "findings": findings, "hits": hits,
                   "vulnerable_checks": vuln}, f, ensure_ascii=False, indent=1)
    print("SUMMARY hits=%d/%d vulnerable=%s" % (hits, len(findings), ",".join(vuln) or "none"))
    return 0 if (len(vuln) == 3 and hits == 4) else 1


if __name__ == "__main__":
    sys.exit(main())
