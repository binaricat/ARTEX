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
  /oauth/*           OAuth 流程缺陷（redirect_uri 前缀绕过、code 复用）
  /profile + /admin/view  二阶注入（存储值进另一 SQL 上下文）
  /merge + /config   原型污染（__proto__ 无守卫合并）
  /nosql/login       NoSQL 操作符注入（$ne/$regex 原样解释）
  /reset + /inbox/<u> 密码重置投毒（链接 host 取自 X-Forwarded-Host）
  /avatar/<u>.js     缓存欺骗（私有数据 + 可缓存后缀）
  /version /api /api/v1/*  容器/编排面（k8s 匿名可读；/api/v1/secrets 403 RBAC 基线）
  /containers/json /v2/keys/ /pods  Docker API / etcd v2 / kubelet 未授权只读 mock
  /cloud-cred/*      云凭据 mock（whoami/list-buckets/list-instances，Bearer token 校验）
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

# ---- 授权门后新增技能族的靶场数据 ----
OAUTH_CLIENT = "demo-app"
OAUTH_SECRET = "demo-secret"
OAUTH_CODES = {}                       # code -> {"user":..., "used": False}
RESET_TOKENS = {}                      # user -> {"token":..., "link":...}（模拟邮件投递）
POLLUTE_PROTO = {"site": "demo", "greeting": "hello"}   # 模拟 JS 的"原型对象"
POLLUTED = {}                          # __proto__ 合并落点（无守卫）
NOSQL_USERS = {"admin": {"pw": "s3cr3t!", "role": "admin"},
               "alice": {"pw": "password123", "role": "user"}}
STORED_PROFILES = {}                   # user -> nick（二阶注入的存储位）
EMAILS = {"alice": "alice@corp.test", "admin": "root@corp.test"}  # 缓存欺骗的"私有数据"
MOCK_CRED = "mock-cred-token-12345678"  # 云凭据 mock 的有效 token（经 Bearer 头校验）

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
        elif path == "/oauth/authorize":
            # 缺陷 1：redirect_uri 只做【前缀】匹配 → https://app.demo.evil.io 绕过
            rid = (q.get("redirect_uri") or [""])[0]
            user = (q.get("user") or ["alice"])[0]
            state = (q.get("state") or [""])[0]
            if not rid.startswith("https://app.demo"):
                self.json(400, {"error": "redirect_uri not allowed"})
                return
            code = "OC" + hashlib.md5((rid + user + str(time.time())).encode()).hexdigest()[:12]
            OAUTH_CODES[code] = {"user": user, "used": False}
            sep = "&" if "?" in rid else "?"
            loc = rid + sep + "code=" + code + ("&state=" + state if state else "")
            self.reply(302, "redirect", "text/plain; charset=utf-8", {"Location": loc})
        elif path == "/admin/view":
            # 二阶注入 sink：STORED_PROFILES 里存的 nick 被【另一处】拼进 SQL
            user = (q.get("user") or ["alice"])[0]
            nick = STORED_PROFILES.get(user, "")
            con = sqlite3.connect(":memory:")
            try:
                con.execute("CREATE TABLE t (username TEXT, nick TEXT)")
                con.execute("INSERT INTO t VALUES ('alice','alice-nick')")
                cur = con.execute("SELECT username, nick FROM t WHERE username='" + user + "' AND nick='" + nick + "'")  # 漏洞：二阶拼接
                self.json(200, {"rows": cur.fetchall()})
            except Exception as e:
                self.reply(500, "second-order query failed: " + str(e), "text/plain; charset=utf-8")
            finally:
                con.close()
        elif path == "/config":
            # 原型污染的可见面："新对象"继承被污染的原型键
            merged = dict(POLLUTE_PROTO); merged.update(POLLUTED)
            self.json(200, {"config": merged, "polluted_keys": sorted(POLLUTED.keys())})
        elif path.startswith("/avatar/"):
            # 缓存欺骗：私有数据被当静态资源返回，且响应可缓存
            name = path[len("/avatar/"):]
            user = name.rsplit(".", 1)[0] if "." in name else name
            self.reply(200, json.dumps({"user": user, "email": EMAILS.get(user, "unknown@corp.test")}, ensure_ascii=False),
                       "application/javascript; charset=utf-8",
                       {"Cache-Control": "public, max-age=300"})
        elif path.startswith("/inbox/"):
            # 模拟邮件收件箱：能看到投毒后的重置链接长什么样
            user = path[len("/inbox/"):]
            info = RESET_TOKENS.get(user)
            self.json(200, {"user": user, "reset_link": (info or {}).get("link", "")})
        elif path == "/version":
            # 容器面 mock：k8s gitVersion 与 Docker ApiVersion 共用一个版本端点
            self.json(200, {"gitVersion": "v1.29.4", "major": "1", "minor": "29", "gitCommit": "mock-commit",
                            "ApiVersion": "1.47.2", "Os": "linux", "Arch": "amd64"})
        elif path == "/api":
            self.json(200, {"kind": "APIVersions", "versions": ["v1"], "serverAddressByClientCIDRs": []})
        elif path == "/api/v1/namespaces":
            self.json(200, {"kind": "NamespaceList", "apiVersion": "v1",
                            "items": [{"metadata": {"name": "default"}}]})
        elif path == "/api/v1/pods":
            self.json(200, {"kind": "PodList", "apiVersion": "v1", "items": []})
        elif path == "/api/v1/secrets":
            # 基线：secrets 读取被 RBAC 拒绝 → 探针必须判 AUTH 而不是 HIT
            self.json(403, {"kind": "Status", "apiVersion": "v1", "status": "Failure",
                            "message": "secrets is forbidden: User cannot list resource", "reason": "Forbidden", "code": 403})
        elif path == "/containers/json":
            # Docker API 未授权（2375 暴露语义）：只读容器清单
            self.reply(200, json.dumps([{"Id": "a1b2c3d4e5f60011", "Image": "nginx:latest",
                                         "Names": ["/range-web"], "State": "running"}]), "application/json")
        elif path == "/v2/keys/":
            # etcd v2 未授权读：只列目录前缀，不放真实 secret 值
            self.json(200, {"action": "get", "node": {"key": "/", "dir": True,
                                                      "nodes": [{"key": "/registry", "dir": True}]}})
        elif path == "/pods":
            # kubelet 10250 匿名只读
            self.json(200, {"kind": "PodList", "apiVersion": "v1", "items": []})
        elif path.startswith("/cloud-cred/"):
            # 云凭据 mock：Bearer 校验失败 → 403（探针必须判 AUTH）；只读枚举端点
            tok = self.headers.get("Authorization", "").replace("Bearer ", "")
            if tok != MOCK_CRED:
                self.json(403, {"error": "SignatureDoesNotMatch: invalid credential"})
                return
            sub = path[len("/cloud-cred/"):]
            if sub == "whoami":
                self.json(200, {"account": "acs:mock::1024330011:root", "cloud": "mock-cloud",
                                "arn_prefix": "acs:ram::1024330011:role/prod"})
            elif sub == "list-buckets":
                self.json(200, {"buckets": ["corp-prod-assets", "corp-backup-logs"]})
            elif sub == "list-instances":
                self.json(200, {"instances": ["i-bp1mock123abc"]})
            else:
                self.json(404, {"error": "no such endpoint"})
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
        elif pr.path == "/oauth/token":
            form = urllib.parse.parse_qs(self.body_str())
            code, rid = form.get("code", [""])[0], form.get("redirect_uri", [""])[0]
            info = OAUTH_CODES.get(code)
            if not info:
                self.json(400, {"error": "bad code"}); return
            # 缺陷 2：used 标记只写不查 → 授权码可无限次兑换
            OAUTH_CODES[code]["used"] = True
            self.json(200, {"access_token": "AT-" + code, "user": info["user"], "note": "code accepted"})
        elif pr.path == "/merge":
            # 原型污染：合并用户 JSON 进"原型"，__proto__ 无守卫
            try:
                obj = json.loads(self.body_str() or "{}")
            except Exception:
                self.json(400, {"error": "bad json"}); return
            proto = obj.pop("__proto__", None)
            if isinstance(proto, dict):
                POLLUTED.update(proto)  # 漏洞：无 __proto__/constructor 守卫
            self.json(200, {"merged": obj})
        elif pr.path == "/nosql/login":
            # NoSQL 操作符注入：值是 dict 时按操作符解释（$ne/$regex/$gt）
            try:
                obj = json.loads(self.body_str() or "{}")
            except Exception:
                self.json(400, {"error": "bad json"}); return
            user, passw = obj.get("user"), obj.get("pass")
            rec = NOSQL_USERS.get(user if isinstance(user, str) else "")
            ok = False
            if rec:
                if isinstance(passw, dict):
                    op = next(iter(passw.items()), (None, None))
                    val = passw.get(op[0])
                    if op[0] == "$ne":
                        ok = val != rec["pw"]          # 漏洞：$ne 只要不是真密码就过
                    elif op[0] == "$regex":
                        ok = re.search(str(val), rec["pw"]) is not None
                    elif op[0] == "$gt":
                        ok = rec["pw"] > str(val)
                else:
                    ok = passw == rec["pw"]
            if ok:
                self.json(200, {"token": issue_jwt(user if isinstance(user, str) else ""), "user": user, "role": rec["role"]})
            else:
                self.json(401, {"error": "login failed"})
        elif pr.path == "/reset":
            form = urllib.parse.parse_qs(self.body_str())
            user = form.get("user", [""])[0]
            if user not in USERS:
                self.json(404, {"error": "no such user"}); return
            # 漏洞：重置链接的 host 取自 X-Forwarded-Host（可投毒）
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "range.local"
            token = hashlib.md5((user + str(time.time())).encode()).hexdigest()[:16]
            link = "https://" + host + "/reset-confirm?token=" + token + "&user=" + user
            RESET_TOKENS[user] = {"token": token, "link": link}
            self.json(200, {"sent": True, "user": user})
        elif pr.path == "/profile":
            form = urllib.parse.parse_qs(self.body_str())
            user, nick = form.get("user", [""])[0], form.get("nick", [""])[0]
            STORED_PROFILES[user] = nick   # 二阶注入的存储位（此处无过滤）
            self.json(200, {"stored": True, "user": user})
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