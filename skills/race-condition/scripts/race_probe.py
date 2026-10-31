#!/usr/bin/env python3
"""
race_probe.py -u URL --req-file req.txt [--mode lastbyte|barrier] [--concurrency 20]
                [--rounds 3] [--success-re "success|ok"] [--host HOST] [--timeout 10] [--out OUTDIR]

参考模板 —— 非通用成品。执行前复制到 OUTDIR 并按目标改：req.txt 原始请求模板、
成功判定关键字。stdlib only（原生 socket，无第三方依赖）。
last-byte 模式：N 条连接先发完整请求、仅保留最后一块字节，蓄齐后同时发出（同步精度最高）。
barrier 模式：N 线程 keep-alive 就位后栅栏同时发送（实现简单，精度 ~ms）。
纪律：默认 20 并发 × 3 轮；出现 5xx/风控/连接重置立即停；只对授权测试对象使用。
输出 JSON 摘要 + OUTDIR/report.json。
"""
import argparse, json, os, socket, ssl, threading, time, urllib.parse

UA = "Mozilla/5.0 (race-probe)"

def parse_req_file(path):
    """req.txt: 完整原始 HTTP 请求。请求体最后 8 字节作为'最后一块'（lastbyte 模式）。"""
    with open(path, "rb") as f:
        raw = f.read()
    if not raw.endswith(b"\r\n\r\n") and b"\r\n\r\n" not in raw:
        raise SystemExit("req.txt must be a full raw HTTP request with body")
    return raw

def connect(host, port, use_tls, timeout):
    s = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    return s

def read_response(sock):
    data = b""
    sock.settimeout(5)
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
            if len(data) > 1048576:
                break
    except Exception:
        pass
    return data

def run_lastbyte(args, req, host, port, use_tls):
    """预留每个连接的最后 1 字节，蓄齐后同时发出。"""
    socks, reserved = [], []
    try:
        for _ in range(args.concurrency):
            s = connect(host, port, use_tls, args.timeout)
            s.sendall(req[:-1])  # 发完整请求，只留最后一个字节
            socks.append(s)
            reserved.append(s)
        time.sleep(0.05)  # 让头部先行落位
        for s in reserved:
            try:
                s.sendall(req[-1:])  # 同步放出最后字节
            except Exception:
                pass
        results = []
        for s in socks:
            data = read_response(s)
            results.append(data)
        return results
    finally:
        for s in socks:
            try: s.close()
            except Exception: pass

class BarrierRunner(threading.Thread):
    def __init__(self, barrier, args, req, host, port, use_tls, out):
        super().__init__(daemon=True)
        self.barrier, self.args, self.req = barrier, args, req
        self.host, self.port, self.use_tls, self.out = host, port, use_tls, out
    def run(self):
        try:
            s = connect(self.host, self.port, self.use_tls, self.args.timeout)
            self.barrier.wait(timeout=15)
            s.sendall(self.req)
            self.out.append(read_response(s))
            s.close()
        except Exception as e:
            self.out.append(b"ERR:" + str(e).encode())

def run_barrier(args, req, host, port, use_tls):
    barrier = threading.Barrier(args.concurrency)
    out = []
    threads = [BarrierRunner(barrier, args, req, host, port, use_tls, out) for _ in range(args.concurrency)]
    for t in threads: t.start()
    for t in threads: t.join(30)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-u", "--url", required=True)
    ap.add_argument("--req-file", required=True, help="raw HTTP request template (full, with body)")
    ap.add_argument("--mode", default="lastbyte", choices=["lastbyte", "barrier"])
    ap.add_argument("--concurrency", type=int, default=20)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--success-re", default="", help="substring marking a SUCCESS response")
    ap.add_argument("--host", help="override Host header for connection target")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--out", default="race-out")
    args = ap.parse_args()

    req = parse_req_file(args.req_file)
    pr = urllib.parse.urlparse(args.url)
    use_tls = pr.scheme == "https"
    host = args.host or pr.hostname
    port = pr.port or (443 if use_tls else 80)
    marker = args.success_re.encode() if args.success_re else None

    report = {"url": args.url, "mode": args.mode, "concurrency": args.concurrency,
              "rounds": [], "stopped": "exhausted"}
    for rnd in range(1, args.rounds + 1):
        print("round", rnd)
        if args.mode == "lastbyte":
            resps = run_lastbyte(args, req, host, port, use_tls)
        else:
            resps = run_barrier(args, req, host, port, use_tls)
        hits = []
        for i, data in enumerate(resps):
            head = data[:400].decode("utf-8", "ignore")
            status = head.split(" ")[1] if head.startswith("HTTP") else "ERR"
            ok = bool(marker and marker in data)
            if ok:
                hits.append({"i": i, "status": status, "snippet": data[:300].decode("utf-8", "ignore")})
            print("  #", i, status, "SUCCESS" if ok else "")
        report["rounds"].append({"round": rnd, "responses": len(resps), "hits": hits})
        if len(hits) >= 2:
            report["stopped"] = "confirmed - 2+ hits in one round"
            break
        if any(d.startswith(b"ERR:") or b" 5" in d[:20] for d in resps):
            report["stopped"] = "abnormal responses - stopped"
            break
        time.sleep(2)
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, "report.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("stopped:", report["stopped"], "report:", path)

if __name__ == "__main__":
    main()