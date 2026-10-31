#!/usr/bin/env python3
"""
harness.py [--base-port 18087]

ARTEX 攻击技能族自证靶场回归：起 range + callback server，用技能自带检测脚本打靶，
输出 PASS/FAIL 记分卡。stdlib only。用法：python tools/selftest/harness.py
覆盖：技能 lint、SQLi 探测、IDOR 双账号、竞态 last-byte、上传矩阵解析、目录爆破、
SSRF 回连、payload 生成器、靶场语义自检（命令注入/SSTI/JWT alg:none）。
"""
import base64, hashlib, json, os, re, socket, subprocess, sys, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SKILLS = os.path.join(ROOT, "skills")
PORT = 18087
CB_PORT = 18088
BASE = "http://127.0.0.1:" + str(PORT)
PY = sys.executable

RESULTS = []

def record(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + ("  - " + detail if detail else ""))

# ---------- 1. skill lint ----------
FAMILY = ["attack-playbook", "injection-exploit", "ssrf-exploit", "authz-bypass",
          "file-upload-exploit", "xss-exploit", "brute-force", "component-exploit",
          "deserialization-exploit", "race-condition", "cache-poisoning",
          "graphql-exploit", "logic-abuse", "chain-attack", "misconfig-exploit"]

def lint_skills():
    bad = []
    for s in FAMILY + ["tool-armory"]:
        p = os.path.join(SKILLS, s, "SKILL.md")
        if not os.path.isfile(p):
            bad.append(s + ":missing"); continue
        md = open(p, encoding="utf-8").read()
        m = re.search(r"^name:\s*(\S+)", md, re.M)
        if not m or m.group(1).strip() != s:
            bad.append(s + ":name-mismatch")
        if not re.search(r"^description:\s*\S", md, re.M):
            bad.append(s + ":no-description")
        if s in FAMILY:
            for section in ("边界与禁止", "完成定义"):
                if ("## " + section) not in md:
                    bad.append(s + ":missing-" + section)
            if s != "attack-playbook" and ("## 与平台工具的契约" not in md):
                bad.append(s + ":missing-contract")
    record("skill-lint(16)", not bad, ",".join(bad) or "all frontmatter+sections ok")

# ---------- helpers ----------
def wait_port(port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            s = socket.create_connection(("127.0.0.1", port), 1); s.close(); return True
        except Exception:
            time.sleep(0.2)
    return False

def http_get(url, headers=None, timeout=10):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore")
    except Exception as e:
        return 0, str(e)

def run_script(path, args, timeout=120):
    p = subprocess.run([PY, path] + args, capture_output=True, text=True, timeout=timeout, cwd=HERE)
    return p.returncode, p.stdout + p.stderr

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

# ---------- 2. range sanity ----------
def range_sanity():
    st, body = http_get(BASE + "/search?q=" + urllib.parse.quote("a; echo marker99;"))
    record("range-cmdi-sim", "marker99" in body, body[:80])
    st, body = http_get(BASE + "/render?tpl=" + urllib.parse.quote("{{7*7}}"))
    record("range-ssti-sim", "49" in body, body[:80])
    h = b64u(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    p = b64u(json.dumps({"user": "alice", "role": "admin"}).encode())
    none_token = h + "." + p + "."
    st, body = http_get(BASE + "/api/whoami", {"Authorization": "Bearer " + none_token})
    ok = st == 200 and "alice" in body
    record("range-jwt-none(漏洞语义)", ok, body[:80])
    st, body = http_get(BASE + "/api/order/1001")
    record("range-noauth-denied(基线)", st == 401, str(st))

# ---------- 3. injection_probe ----------
def test_sqli():
    rc, out = run_script(os.path.join(SKILLS, "injection-exploit", "scripts", "injection_probe.py"),
                         ["-u", BASE + "/api/user?id=2", "--params", "id", "--mode", "all", "--rate", "20", "--out", "out-inj"])
    ok = rc == 0 and ("BOOL" in out or "ERROR:sqlite" in out)
    lines = [l for l in out.strip().splitlines() if l.strip()]
    record("injection_probe(SQLi 判别)", ok, lines[-2] if len(lines) >= 2 else "no output")

# ---------- 4. idor_diff ----------
def test_idor():
    tok = {}
    for u in ("alice", "bob"):
        data = urllib.parse.urlencode({"user": u, "pass": "password123"}).encode()
        req = urllib.request.Request(BASE + "/login", data=data)
        with urllib.request.urlopen(req, timeout=10) as r:
            tok[u] = json.loads(r.read()).get("token", "")
    rc, out = run_script(os.path.join(SKILLS, "authz-bypass", "scripts", "idor_diff.py"),
                         ["--acc-a", "Cookie: token=" + tok["alice"], "--acc-b", "Cookie: token=" + tok["bob"],
                          "--url", BASE + "/api/order/{id}", "--ids", "1001,1002", "--field", "owner",
                          "--rate", "20", "--out", "out-idor"])
    matrix = {}
    try: matrix = json.load(open("out-idor/matrix.json", encoding="utf-8"))
    except Exception: pass
    hits = sum(1 for x in matrix.get("matrix", []) if x.get("verdict") == "IDOR-HIT")
    record("idor_diff(双账号越权)", rc == 0 and hits >= 1, "hits=" + str(hits))

# ---------- 5. race_probe ----------
def test_race():
    req = ("POST /redeem HTTP/1.1\r\nHost: 127.0.0.1:" + str(PORT) + "\r\n"
           "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\n"
           "Connection: close\r\n\r\ncode=RANGE-CODE").encode()
    open("race-req.txt", "wb").write(req)
    rc, out = run_script(os.path.join(SKILLS, "race-condition", "scripts", "race_probe.py"),
                         ["-u", BASE + "/redeem", "--req-file", "race-req.txt", "--mode", "lastbyte",
                          "--concurrency", "15", "--rounds", "2", "--success-re", "redeemed", "--out", "out-race"])
    rep = {}
    try: rep = json.load(open("out-race/report.json", encoding="utf-8"))
    except Exception: pass
    hits = sum(len(r.get("hits", [])) for r in rep.get("rounds", []))
    record("race_probe(竞态命中>=2)", hits >= 2, "hits=" + str(hits) + " stopped=" + str(rep.get("stopped", "?")))

# ---------- 6. upload_matrix ----------
def test_upload():
    rc, out = run_script(os.path.join(SKILLS, "file-upload-exploit", "scripts", "upload_matrix.py"),
                         ["-u", BASE + "/upload", "-f", "file", "--check", BASE + "/up/{NAME}",
                          "--rate", "20", "--out", "out-up"])
    rep = {}
    try: rep = json.load(open("out-up/report.json", encoding="utf-8"))
    except Exception: pass
    parsed = [x["name"] for x in rep.get("results", []) if x.get("parsed")]
    record("upload_matrix(解析判定)", rc == 0 and len(parsed) >= 1, "parsed=" + (",".join(parsed) or "none"))

# ---------- 7. brute path ----------
def test_brute():
    wl = ["about", "contact", "hidden-admin-portal", "team"]
    open("wl.txt", "w").write("\n".join(wl))
    rc, out = run_script(os.path.join(SKILLS, "brute-force", "scripts", "brute.py"),
                         ["path", "-u", BASE, "--wordlist", "wl.txt", "--rate", "50", "--out", "out-brute"])
    record("brute_path(目录发现)", rc == 0 and "FOUND /hidden-admin-portal" in out, out.strip().splitlines()[-1] if out.strip() else "no output")

# ---------- 8. ssrf -> callback ----------
def test_ssrf():
    token = "range-ssrf-" + str(int(time.time()))
    st, body = http_get(BASE + "/ping?url=" + urllib.parse.quote("http://127.0.0.1:" + str(CB_PORT) + "/" + token))
    time.sleep(0.5)
    logf = os.path.join(HERE, "cb.jsonl")
    logged = os.path.isfile(logf) and token in open(logf, encoding="utf-8").read()
    record("ssrf(callback 回连闭环)", logged, (body[:100] or str(st)))

# ---------- 9. xss_payloads ----------
def test_xssgen():
    rc, out = run_script(os.path.join(SKILLS, "xss-exploit", "scripts", "xss_payloads.py"),
                         ["--context", "html", "--filtered", "<>", "--out", "out-xss"])
    ok = rc == 0 and "probe viable:" in out
    record("xss_payloads(生成器)", ok, out.strip().splitlines()[0] if out.strip() else "no output")

def main():
    os.chdir(HERE)
    print("== ARTEX 攻击技能族自证靶场 ==")
    lint_skills()
    rng = subprocess.Popen([PY, os.path.join(HERE, "range.py"), "--port", str(PORT), "--updir", "up"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cb = subprocess.Popen([PY, os.path.join(SKILLS, "ssrf-exploit", "scripts", "callback_server.py"),
                           "--port", str(CB_PORT), "--log", "cb.jsonl"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(PORT):
            record("range-startup", False, "port not open"); return
        if not wait_port(CB_PORT):
            record("callback-startup", False, "port not open"); return
        record("range-startup", True, "range+callback up")
        range_sanity()
        test_sqli()
        test_idor()
        test_race()
        test_upload()
        test_brute()
        test_ssrf()
        test_xssgen()
    finally:
        rng.terminate(); cb.terminate()
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print("== scorecard: %d/%d passed ==" % (passed, len(RESULTS)))
    sys.exit(0 if passed == len(RESULTS) else 1)

if __name__ == "__main__":
    main()