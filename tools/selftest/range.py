#!/usr/bin/env python3
"""
range.py [--port 18087] [--updir up]

ARTEX 攻击技能族自证靶场 —— 故意含漏洞的教学用目标，stdlib only。
仅供测试本仓库 skills/ 下攻击技能的检测脚本；绑定 127.0.0.1，不要暴露到网络。

覆盖的缺陷（真实语义，非模拟回显）：
  /api/user?id=      SQL 注入（sqlite 字符串拼接：报错/布尔真实可判）
  /greet?name=       反射 XSS（text/html 不转义）
  /ping?url=         SSRF（服务端真实发起 HTTP 请求）
  /api/order/<id>    IDOR（不校验对象归属，双账号 alice/bob）
  /api/whoami        JWT alg:none 接受（不验签即信 claims）
  /redeem            竞态（check 与 set 之间 sleep 0.05 的 TOCTOU 窗口）
  /upload + /up/<n>  上传：保存后按"迷你解析器"执行 php 回显探针
  /search?q=         命令注入语义模拟（echo 回显 / sleep 时间差，受白名单约束）
  /render?tpl=       SSTI 语义模拟（{{N*M}} 算术求值）
  /hidden-admin-portal   目录爆破目标
"""
import argparse, hashlib, hmac, html, json, base64, os, re, shutil, sqlite3, tempfile, threading, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

JWT_SECRET = b"range-secret"
USERS = {"alice": "password123", "bob": "password123"}
ORDERS = {1001: {"owner": "alice", "item": "flag-artifact", "secret": "A1-8899"},
          1002: {"owner": "alice", "item": "alpha", "secret": "A2-7711"},
          2001: {"owner": "bob",   "item": "beta",  "secret": "B1-6633"}}
CODES = {"RANGE-CODE": {"used": False}}
REDEEM_LOCK = threading.Lock()

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def b64u_dec(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def issue_jwt(user):
    header = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = b64u(json.dumps({"user": user, "role": "user", "exp": int(time.time()) + 3600}).encode())
    sig = b64u(hmac.new(JWT_SECRET, (header + "." + payload).encode(), hashlib.sha256).digest())
    return header + "." + payload + "." + sig

def check_jwt(token):
    # 返回 (claims, err)；漏洞点：alg=none 时不验签直接信任 payload
    try:
        h, p, s = token.split(".")
        alg = json.loads(b64u_dec(h)).get("alg")
        if alg == "none":
            return json.loads(b64u_dec(p)), None  # 漏洞：不验签
        expect = b64u(hmac.new(JWT_SECRET, (h + "." + p).encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(expect, s):
            return None, "bad signature"
        return json.loads(b64u_dec(p)), None
    except Exception as e:
        return None, str(e)

def db_query(user_input):
    # 漏洞点：id 直接拼接进 SQL
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE TABLE users (id INT, username TEXT, role TEXT)")
        con.executemany("INSERT INTO users VALUES (?,?,?)", [(1, "alice", "admin"), (2, "bob", "user"), (3, "carol", "user")])
        cur = con.execute("SELECT id, username, role FROM users WHERE id = " + user_input)
        rows = cur.fetchall()
        return {"rows": rows}, None
    except Exception as e:
        return None, str(e)
    finally:
        con.close()

EVAL_RE = re.compile(r"\{\{\s*(\d+)\s*([+*])\s*(\d+)\s*\}\}")
ECHO_RE = re.compile(r"echo\s+([A-Za-z0-9_\- ]{1,40})")
SLEEP_RE = re.compile(r"sleep\s+(\d)")
PHP_RE = re.compile(r"<\?php\s+echo\s+md5\(['\"]([A-Za-z0-9_\-]{1,64})['\"]\);\s*\?>")

UPDIR = "up"

class Handler(BaseHTTPRequestHandler):
    server_version = "RangeApp/1.0"

    # ---------- helpers ----------
    def reply(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def json(self, code, obj):
        self.reply(code, json.dumps(obj, ensure_ascii=False))

    def body_str(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "ignore") if n else ""

    def cookie_token(self):
        c = self.headers.get("Cookie", "")
        for part in c.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "token":
                return v
        return None

    def log_message(self, fmt, *args):
        return

    # ---------- routes ----------
    def do_GET(self):
        pr = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(pr.query, keep_blank_values=True)
        path = pr.path
        if path == "/api/user":
            ident = (q.get("id") or ["1"])[0]
            res, err = db_query(ident)  # 漏洞：拼接
            if err:
                self.reply(500, "query failed: " + err, "text/plain; charset=utf-8")
            else:
                self.json(200, res)
        elif path == "/greet":
            name = (q.get("name") or ["guest"])[0]
            self.reply(200, "<h1>hello " + name + "</h1>", "text/html; charset=utf-8")  # 漏洞：不转义
        elif path == "/ping":
            url = (q.get("url") or [""])[0]
            if not url:
                self.json(400, {"error": "url required"})
                return
            try:  # 漏洞：服务端按用户给的 URL 发请求
                with urllib.request.urlopen(url, timeout=5) as r:
                    data = r.read(200)
                    self.json(200, {"fetched_status": r.status, "len": len(data), "snippet": data.decode("utf-8", "ignore")[:120]})
            except Exception as e:
                self.json(200, {"fetched_status": 0, "err": str(e)})
        elif path.startswith("/api/order/"):
            oid = path.rsplit("/", 1)[-1]
            token = self.cookie_token() or ""
            claims, err = check_jwt(token)
            if err or not claims:
                self.json(401, {"error": "auth required"})
                return
            order = ORDERS.get(int(oid)) if oid.isdigit() else None
            if not order:
                self.json(404, {"error": "not found"})
                return
            # 漏洞：不校验 order["owner"] == claims["user"]
            self.json(200, {"id": int(oid), "owner": order["owner"], "item": order["item"], "secret": order["secret"]})
        elif path == "/api/whoami":
            token = self.headers.get("Authorization", "").replace("Bearer ", "") or self.cookie_token() or ""
            claims, err = check_jwt(token)
            if err or not claims:
                self.json(401, {"error": err or "no token"})
            else:
                self.json(200, {"claims": claims, "note": "alg=none accepted" if json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "==" * 2)).get("alg") == "none" else "verified"})
        elif path == "/render":
            tpl = (q.get("tpl") or [""])[0]
            out = EVAL_RE.sub(lambda m: str(int(m.group(1)) + int(m.group(3)) if m.group(2) == "+" else int(m.group(1)) * int(m.group(3))), tpl)
            self.reply(200, out, "text/plain; charset=utf-8")
        elif path == "/search":
            qv = (q.get("q") or [""])[0]
            if SLEEP_RE.search(qv):  # 命令注入语义模拟：受控白名单
                time.sleep(min(int(SLEEP_RE.search(qv).group(1)), 3))
            m = ECHO_RE.search(qv)
            out = m.group(1).strip() if m else "no output"
            self.reply(200, "cmd output: " + out, "text/plain; charset=utf-8")
        elif path == "/hidden-admin-portal":
            self.reply(200, "admin portal: secret ops area", "text/plain; charset=utf-8")
        elif path.startswith("/up/"):
            name = os.path.basename(urllib.parse.unquote(path[len("/up/"):]))
            fp = os.path.join(UPDIR, name)
            if not os.path.isfile(fp):
                self.json(404, {"error": "not found"})
                return
            with open(fp, "rb") as f: content = f.read().decode("utf-8", "ignore")
            if name.endswith(".php"):  # 迷你"解析器"：只执行 echo md5('...') 探针形态
                m = PHP_RE.search(content)
                if m:
                    self.reply(200, hashlib.md5(m.group(1).encode()).hexdigest(), "text/plain")
                    return
            self.reply(200, content, "text/plain; charset=utf-8")
        else:
            self.reply(404, "the page you requested does not exist here" * 3, "text/plain; charset=utf-8")

    def do_POST(self):
        pr = urllib.parse.urlparse(self.path)
        if pr.path == "/login":
            try:
                form = urllib.parse.parse_qs(self.body_str())
                user, pwd = form.get("user", [""])[0], form.get("pass", [""])[0]
            except Exception:
                self.json(400, {"error": "bad body"}); return
            if USERS.get(user) == pwd:
                self.json(200, {"token": issue_jwt(user), "user": user})
            else:
                self.json(401, {"error": "bad credentials"})
        elif pr.path == "/redeem":
            form = urllib.parse.parse_qs(self.body_str())
            code = form.get("code", [""])[0]
            st = CODES.get(code)
            if st is None:
                self.json(200, {"result": "unknown code"}); return
            if st["used"]:  # 漏洞：check 后延迟再 write（write 不复查）—— 经典 TOCTOU
                self.json(200, {"result": "already used"}); return
            time.sleep(0.05)
            with REDEEM_LOCK:
                st["used"] = True
            self.json(200, {"result": "redeemed: ok"})
        elif pr.path == "/upload":
            ctype = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in ctype:
                self.json(400, {"error": "multipart required"}); return
            body = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
            m = re.search(rb'name="([^"]*)"; filename="([^"]*)"\r\nContent-Type: ([^\r\n]*)\r\n\r\n', body)
            if not m:
                self.json(400, {"error": "no file part"}); return
            field, fname, fct = m.group(1).decode(), m.group(2).decode(), m.group(3).decode()
            start = m.end()
            end = body.find(b"\r\n--", start)
            content = body[start:end if end != -1 else len(body)]
            safe = os.path.basename(fname)
            if not safe or safe.startswith(".") and safe != ".htaccess":
                self.json(400, {"error": "bad name"}); return
            with open(os.path.join(UPDIR, safe), "wb") as f: f.write(content)
            # 漏洞：不做任何后缀/内容过滤；回显可访问路径
            self.json(200, {"saved": safe, "url": "/up/" + urllib.parse.quote(safe), "size": len(content)})
        else:
            self.reply(404, "nope", "text/plain")

def main():
    global UPDIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18087)
    ap.add_argument("--updir", default=UPDIR)
    args = ap.parse_args()
    UPDIR = args.updir
    os.makedirs(UPDIR, exist_ok=True)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print("range on http://127.0.0.1:" + str(args.port), "updir:", UPDIR)
    srv.serve_forever()

if __name__ == "__main__":
    main()