#!/usr/bin/env python3
"""
cache_poison_probe.py -u http://127.0.0.1:18087 [--path /cache/page] [--out out-cache]

Web 缓存投毒探测（stdlib only）。攻击者把自证标记放进**不进缓存键**的输入里，响应被缓存后，
其他访客拿到的是被投毒的版本。判定必须靠「二次无头请求」——第一次回显只能说明有反射，
第二次不带该头还能看到标记，才说明标记进了共享缓存。

  P1 缓存存在          响应带 X-Cache / Age / Cache-Control: public → 该路径会被缓存
  P2 非键输入回显      把标记放进 X-Forwarded-Host 等不进键的输入 → 响应里出现标记
  P3 二次无头命中      不带任何头的普通请求仍返回标记 → 投毒成立（缓存里是被污染的内容）
  P4 加固基线          加固版：不可缓存（no-store）且不回显该头

**红线**：只对低频路径投毒、只写一次、载荷是无外链无脚本的自证标记；
不投毒首页或热门路径，不读取他人缓存条目，不刷失效接口。
"""
import argparse
import json
import os
import sys
import time
import urllib.request

MARK = "cbpoison42"
UNKEYED_HEADERS = ("X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Port",
                    "X-Original-URL", "X-Rewrite-URL")


def get(url, headers=None, timeout=10):
    r = urllib.request.Request(url)
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode("utf-8", "ignore")
    except Exception as e:
        return 0, {}, str(e)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-u", "--url", required=True)
    ap.add_argument("--path", default="/cache/page", help="用于投毒验证的低频路径")
    ap.add_argument("--secure-path", default="", help="加固版路径，留空则用 <path>/secure")
    ap.add_argument("--out", default="out-cache")
    args = ap.parse_args()
    base = (args.url if "//" in args.url else "http://" + args.url).rstrip("/")
    secure_path = args.secure_path or args.path.rstrip("/") + "/secure"
    findings = []

    def add(check, verdict, evidence):
        findings.append({"check": check, "verdict": verdict, "evidence": evidence})
        print(verdict + " " + check + " - " + evidence)

    # ---- P1 缓存存在 ----
    st, h, body = get(base + args.path)
    cc = (h.get("cache-control") or "").lower()
    cacheable = ("public" in cc) or ("max-age" in cc) or ("x-cache" in h) or ("age" in h)
    add("P1 响应可被共享缓存（Cache-Control / X-Cache / Age）", "HIT" if cacheable else "MISS",
        "cc=%s x-cache=%s age=%s" % (cc or "(none)", h.get("x-cache", "-"), h.get("age", "-")))

    # ---- P2 非键输入回显（投毒写入：带标记的请求会覆盖缓存条目） ----
    st2, h2, body2 = get(base + args.path, {"X-Forwarded-Host": MARK + ".example"})
    echoed = MARK in body2
    add("P2 非键输入（X-Forwarded-Host）的标记回显进响应", "HIT" if echoed else "MISS",
        "echoed=%s status=%d x-cache=%s" % (echoed, st2, h2.get("x-cache", "-")))
    time.sleep(0.3)

    # ---- P3 二次无头命中（不带任何头的普通请求） ----
    st3, h3, body3 = get(base + args.path)
    persisted = MARK in body3
    add("P3 不带该头的普通请求仍返回标记（投毒进入缓存）", "HIT" if persisted else "MISS",
        "x-cache=%s age=%s marker_present=%s" % (h3.get("x-cache", "-"), h3.get("age", "-"), persisted))

    # ---- P4 加固基线 ----
    st4, h4, body4 = get(base + secure_path, {"X-Forwarded-Host": MARK + ".example"})
    cc4 = (h4.get("cache-control") or "").lower()
    secured = ("no-store" in cc4 or "private" in cc4) and (MARK not in body4)
    add("P4 加固版：响应不可缓存且不回显该头（基线）", "HIT" if secured else "MISS",
        "cc=%s marker_present=%s" % (cc4 or "(none)", MARK in body4))

    hits = sum(1 for f in findings if f["verdict"] == "HIT")
    vuln = [f["check"].split(" ")[0] for f in findings if f["verdict"] == "HIT" and f["check"].split(" ")[0] in ("P2", "P3")]
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"target": args.url, "path": args.path, "findings": findings, "hits": hits,
                   "vulnerable_checks": vuln,
                   "note": "marker is inert text; only the low-frequency path was touched once"},
                  f, ensure_ascii=False, indent=1)
    print("SUMMARY hits=%d/%d vulnerable=%s" % (hits, len(findings), ",".join(vuln) or "none"))
    return 0 if (len(vuln) == 2 and hits == 4) else 1


if __name__ == "__main__":
    sys.exit(main())
