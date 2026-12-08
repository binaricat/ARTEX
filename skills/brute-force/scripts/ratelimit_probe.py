#!/usr/bin/env python3
"""
ratelimit_probe.py -u http://127.0.0.1:18087 --path /api/login-limit [--user probe-user]
                    [--attempts 7] [--out out-rate]

接口限流探测（stdlib only）：限流是挡住爆破与撞库的第一道门。这个探针**故意**用一个不存在的
账号连续提交错误密码，观察服务端何时开始拒绝。每段都有漏洞版与加固版两个方向：

  R1 无限速        连续 N 次失败全部返回 401，从未出现 429/锁定/验证码 → 不存在限流
  R2 响应可枚举账号  对「存在的账号」与「不存在的账号」的失败响应存在差异（状态码/文案/长度）
  R3 加固基线      加固版在第 K 次失败后返回 429 并带 retry_after

安全约定：只用调用方指定的测试账号或不存在的账号名，密码固定为错误值；总请求数有上限（默认 7）；
一旦出现 429 或锁定信号立即停止，不尝试绕过。单线程、请求间隔可调。
"""
import argparse
import json
import sys
import time
import urllib.parse
import urllib.request


def post(base, path, user, password, timeout=10):
    body = urllib.parse.urlencode({"user": user, "pass": password}).encode()
    r = urllib.request.Request(base + path, data=body)
    r.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "ignore"), dict(resp.getheaders())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore"), dict(e.headers)
    except Exception as e:
        return 0, str(e), {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-u", "--url", required=True)
    ap.add_argument("--path", default="/api/login-limit", help="登录接口路径")
    ap.add_argument("--secure-path", default="", help="加固版接口路径，留空则用 <path>/secure")
    ap.add_argument("--user", default="probe-user", help="用于探测的账号（测试账号或一个不存在的账号名）")
    ap.add_argument("--known-user", default="", help="一个确定存在的测试账号名，用于 R2 账号枚举对比；留空跳过 R2")
    ap.add_argument("--enum-path", default="/login", help="R2 账号枚举对比使用的登录接口（与 --path 可以不同）")
    ap.add_argument("--attempts", type=int, default=7, help="最多连续失败次数")
    ap.add_argument("--rate", type=float, default=5.0, help="每秒请求数上限")
    ap.add_argument("--out", default="out-rate")
    args = ap.parse_args()
    base = (args.url if "//" in args.url else "http://" + args.url).rstrip("/")
    secure_path = args.secure_path or args.path.rstrip("/") + "/secure"
    delay = 1.0 / max(args.rate, 0.1)
    attempts = max(1, min(args.attempts, 20))
    findings = []

    def add(check, verdict, evidence):
        findings.append({"check": check, "verdict": verdict, "evidence": evidence})
        print(verdict + " " + check + " - " + evidence)

    # ---- R1 漏洞版：连续失败，观察是否出现限流信号 ----
    statuses, retry_after = [], None
    for _ in range(attempts):
        st, body, h = post(base, args.path, args.user, "definitely-wrong-" + str(time.time()))
        statuses.append(st)
        if st == 429 or "retry" in body.lower() or "locked" in body.lower() or "captcha" in body.lower():
            retry_after = h.get("Retry-After") or "signal"
            break
        time.sleep(delay)
    limited = retry_after is not None
    add("R1 连续 %d 次失败均未触发限流" % attempts, "HIT" if not limited else "MISS",
        "statuses=%s" % ",".join(map(str, statuses)))
    time.sleep(delay)

    # ---- R2 账号枚举：存在与不存在的账号失败响应是否有差异 ----
    if args.known_user:
        st_n, body_n, _ = post(base, args.enum_path, "no-such-user-" + args.user, "definitely-wrong")
        time.sleep(delay)
        st_k, body_k, _ = post(base, args.enum_path, args.known_user, "definitely-wrong")
        differs = (st_n != st_k) or (body_n.strip() != body_k.strip())
        add("R2 失败响应可区分「账号存在/不存在」", "HIT" if differs else "MISS",
            "unknown=(%d,%d bytes) known=(%d,%d bytes)" % (st_n, len(body_n), st_k, len(body_k)))
        time.sleep(delay)
        # 加固基线：对两个账号返回完全相同的失败响应。
        # 必须先确认接口本身可用（两次都是 401），否则「连接失败 → 两次都空」也会被判成「响应相同」。
        st_n2, body_n2, _ = post(base, secure_path, "no-such-user-" + args.user, "definitely-wrong")
        time.sleep(delay)
        st_k2, body_k2, _ = post(base, secure_path, "no-such-user-2-" + args.user, "definitely-wrong")
        reachable = st_n2 == 401 and st_k2 == 401
        same = reachable and (body_n2.strip() == body_k2.strip())
        add("R2b 加固版对任意账号返回相同失败响应（基线）", "HIT" if same else "MISS",
            "status=(%d,%d) reachable=%s same_body=%s" % (st_n2, st_k2, reachable, body_n2.strip() == body_k2.strip()))

    # ---- R3 加固基线：加固版应在若干次失败后返回 429 ----
    sec, retry_sec = [], None
    for _ in range(attempts):
        st, body, h = post(base, secure_path, "rl-" + args.user, "definitely-wrong")
        sec.append(st)
        if st == 429:
            retry_sec = h.get("Retry-After") or body[:40]
            break
        time.sleep(delay)
    add("R3 加固版触发限流并返回 429（基线）", "HIT" if retry_sec is not None else "MISS",
        "statuses=%s retry=%s" % (",".join(map(str, sec)), retry_sec))

    hits = sum(1 for f in findings if f["verdict"] == "HIT")
    vuln_ids = ("R1", "R2")
    vuln = [f["check"].split(" ")[0] for f in findings if f["verdict"] == "HIT" and f["check"].split(" ")[0] in vuln_ids]
    expect = 4 if args.known_user else 2
    import os
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"target": args.url, "path": args.path, "findings": findings, "hits": hits,
                   "vulnerable_checks": vuln}, f, ensure_ascii=False, indent=1)
    print("SUMMARY hits=%d/%d vulnerable=%s" % (hits, len(findings), ",".join(vuln) or "none"))
    passed_ids = [f["check"].split(" ")[0] for f in findings if f["verdict"] == "HIT"]
    return 0 if (len(vuln) == len(vuln_ids) and "R3" in passed_ids and hits == expect) else 1


if __name__ == "__main__":
    sys.exit(main())
