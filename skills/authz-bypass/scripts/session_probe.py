#!/usr/bin/env python3
"""
session_probe.py -u http://127.0.0.1:18087 [--user bob --pass password123] [--out out-session]

会话生命周期缺陷探测（stdlib only）：验证「登出 / 改密之后，旧登录凭证是否还有效」。
账号被盗后攻击者最怕的就是这一条——如果旧 token 一直有效到过期，即使用户改了密码，
攻击者依然能继续读取订单。每段都有漏洞版命中与加固版拒绝两个方向：

  S1 登出不吊销      /auth/logout 后旧 token 仍可访问受保护接口
  S2 改密不吊销      /auth/password 改密后旧 token 仍可访问受保护接口
  S3 Cookie 可被脚本读取   /login 不下发会话 Cookie 属性（HttpOnly 缺失）
  S4 加固基线：登出吊销    /login-secure + /auth/logout/secure 后旧 token 被拒
  S5 加固基线：Cookie 属性 /login-secure 下发 HttpOnly + SameSite

只用一个测试账号，改密后在 finally 里改回原密码。单线程、请求间隔可调。
"""
import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request


def req(base, path, data=None, headers=None, timeout=10):
    body = urllib.parse.urlencode(data).encode() if data else None
    r = urllib.request.Request(base + path, data=body)
    if body:
        r.add_header("Content-Type", "application/x-www-form-urlencoded")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, dict(resp.getheaders()), resp.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "ignore")
    except Exception as e:
        return 0, {}, str(e)


def js(body):
    try:
        return json.loads(body)
    except Exception:
        return {}


def cookie_attrs(set_cookie):
    low = (set_cookie or "").lower()
    return {"httponly": "httponly" in low, "samesite": "samesite=" in low, "secure": "secure" in low}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-u", "--url", required=True)
    ap.add_argument("--user", default="bob")
    ap.add_argument("--pass", dest="password", default="password123")
    ap.add_argument("--rate", type=float, default=5.0, help="每秒请求数上限")
    ap.add_argument("--out", default="out-session")
    args = ap.parse_args()
    base = (args.url if "//" in args.url else "http://" + args.url).rstrip("/")
    delay = 1.0 / max(args.rate, 0.1)
    findings = []
    new_pass = args.password + "-changed"

    def add(check, verdict, evidence):
        findings.append({"check": check, "verdict": verdict, "evidence": evidence})
        print(verdict + " " + check + " - " + evidence)

    def login(path="/login"):
        st, hdrs, body = req(base, path, {"user": args.user, "pass": args.password})
        return js(body).get("token", ""), hdrs.get("Set-Cookie", "")

    def protected_ok(token):
        st, _, body = req(base, "/api/me", headers={"Authorization": "Bearer " + token})
        return st == 200 and js(body).get("user") == args.user

    try:
        # ---- S1 登出不吊销 ----
        tok1, _ = login()
        if not tok1:
            add("登录基线", "MISS", "login failed for %s" % args.user)
            os.makedirs(args.out, exist_ok=True)
            with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
                json.dump({"target": args.url, "findings": findings, "hits": 0}, f, ensure_ascii=False, indent=1)
            return 2
        req(base, "/auth/logout", {"x": "1"}, headers={"Authorization": "Bearer " + tok1})
        time.sleep(delay)
        still = protected_ok(tok1)
        add("S1 登出后旧 token 仍可访问受保护接口", "HIT" if still else "MISS",
            "after /auth/logout protected_status_ok=%s" % still)
        time.sleep(delay)

        # ---- S2 改密不吊销 ----
        st, _, body = req(base, "/auth/password", {"user": args.user, "old": args.password, "new": new_pass})
        time.sleep(delay)
        still = protected_ok(tok1)
        add("S2 改密后旧 token 仍可访问受保护接口", "HIT" if (st == 200 and still) else "MISS",
            "password_changed=%s protected_ok=%s" % (st == 200, still))
        # 改密后立刻改回原密码，后续段才能正常登录
        req(base, "/auth/password", {"user": args.user, "old": new_pass, "new": args.password})
        time.sleep(delay)

        # ---- S3 / S5 Cookie 属性 ----
        _, sc_vuln = login("/login")
        a = cookie_attrs(sc_vuln)
        add("S3 登录响应未下发 HttpOnly 会话 Cookie", "HIT" if not (sc_vuln and a["httponly"]) else "MISS",
            "set-cookie=%s httponly=%s" % ("(none)" if not sc_vuln else "present", a["httponly"]))
        time.sleep(delay)

        # ---- S4 / S5 加固基线 ----
        tok2, sc_sec = login("/login-secure")
        b = cookie_attrs(sc_sec)
        add("S5 加固登录下发 HttpOnly + SameSite Cookie（基线）",
            "HIT" if (sc_sec and b["httponly"] and b["samesite"]) else "MISS",
            "httponly=%s samesite=%s" % (b["httponly"], b["samesite"]))
        time.sleep(delay)
        req(base, "/auth/logout/secure", {"x": "1"}, headers={"Cookie": "token=" + tok2})
        time.sleep(delay)
        st, _, _ = req(base, "/auth/secure/me", headers={"Cookie": "token=" + tok2})
        add("S4 加固登出后旧 token 被拒（基线）", "HIT" if st == 401 else "MISS", "status=%d" % st)
    finally:
        # 改密后恢复原密码，避免把靶场账号留在改过的状态
        req(base, "/auth/password", {"user": args.user, "old": new_pass, "new": args.password})
        req(base, "/auth/password/secure", {"user": args.user, "old": new_pass, "new": args.password})

    hits = sum(1 for f in findings if f["verdict"] == "HIT")
    vuln = [f["check"].split(" ")[0] for f in findings if f["verdict"] == "HIT" and f["check"].startswith(("S1", "S2", "S3"))]
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"target": args.url, "user": args.user, "findings": findings, "hits": hits,
                   "vulnerable_checks": vuln}, f, ensure_ascii=False, indent=1)
    print("SUMMARY hits=%d/%d vulnerable=%s" % (hits, len(findings), ",".join(vuln) or "none"))
    return 0 if (len(vuln) == 3 and hits == 5) else 1


if __name__ == "__main__":
    sys.exit(main())
