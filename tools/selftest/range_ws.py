#!/usr/bin/env python3
"""
range_ws.py [--port 18093]

WebSocket 滥用自证靶场 —— stdlib only（手写 RFC6455 握手与帧编解码），绑定 127.0.0.1。

两个端点刻意做成对照：
  /ws         漏洞版：握手【不校验 Origin】（CSWSH），且消息层不校验频道归属
              （订阅任意 user:<名> 都能读到该用户的私有消息）
  /ws-secure  修复版：校验 Origin 白名单 + 订阅前校验频道归属 → 探针用它做基线

探针：skills/websocket-abuse/scripts/ws_probe.py
"""
import argparse, base64, hashlib, json, socket, struct, threading, urllib.parse

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
ALLOWED_ORIGINS = {"https://app.range.test"}

# 私信数据：user:<name> 频道只有该用户本人可订阅（secure 版会校验）
PRIVATE_MESSAGES = {
    "user:alice": ["alice-private-1", "alice-private-2"],
    "user:admin": ["admin-secret-token-xyz", "admin-private-2"],
}


def handshake_key_accept(key):
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()


def read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def recv_frame(conn):
    """读一个客户端帧（RFC6455：客户端帧必须带掩码）。返回 (opcode, payload) 或 None。"""
    head = read_exact(conn, 2)
    if not head:
        return None
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        ext = read_exact(conn, 2)
        if not ext:
            return None
        length = struct.unpack(">H", ext)[0]
    elif length == 127:
        ext = read_exact(conn, 8)
        if not ext:
            return None
        length = struct.unpack(">Q", ext)[0]
    mask = read_exact(conn, 4) if masked else b"\x00\x00\x00\x00"
    if mask is None:
        return None
    payload = read_exact(conn, length) if length else b""
    if payload is None:
        return None
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def send_frame(conn, payload, opcode=0x1):
    """服务端帧（不掩码）。"""
    data = payload.encode() if isinstance(payload, str) else payload
    head = bytes([0x80 | opcode])
    n = len(data)
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + struct.pack(">H", n)
    else:
        head += bytes([127]) + struct.pack(">Q", n)
    conn.sendall(head + data)


def do_handshake(conn, headers):
    key = headers.get("sec-websocket-key")
    if not key:
        return False
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Accept: " + handshake_key_accept(key) + "\r\n\r\n"
    )
    conn.sendall(resp.encode())
    return True


def handle_conn(conn, path, headers):
    secure = path.startswith("/ws-secure")
    origin = headers.get("origin", "")
    if secure and origin not in ALLOWED_ORIGINS:
        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        return
    # 漏洞版：完全不看 Origin —— 任意站点都能带受害者 Cookie 建立连接（CSWSH）
    if not do_handshake(conn, headers):
        return
    send_frame(conn, json.dumps({"hello": True, "secure": secure, "origin": origin}))
    # 漏洞版把连接当成 alice（模拟"浏览器自动带上受害者会话"）
    subscriber = "alice"
    while True:
        frame = recv_frame(conn)
        if not frame:
            return
        opcode, payload = frame
        if opcode == 0x8:  # close
            return
        if opcode != 0x1:
            continue
        try:
            msg = json.loads(payload.decode("utf-8", "ignore"))
        except Exception:
            send_frame(conn, json.dumps({"error": "bad json"}))
            continue
        op = msg.get("op")
        if op == "subscribe":
            channel = str(msg.get("channel", ""))
            owner = channel.split(":", 1)[1] if ":" in channel else ""
            if secure and owner != subscriber:
                send_frame(conn, json.dumps({"error": "forbidden channel", "channel": channel}))
                continue
            # 漏洞版：不校验归属 → 任意用户频道都能订阅
            msgs = PRIVATE_MESSAGES.get(channel, [])
            send_frame(conn, json.dumps({"channel": channel, "messages": msgs, "subscriber": subscriber}))
        elif op == "ping":
            send_frame(conn, json.dumps({"pong": True}))
        else:
            send_frame(conn, json.dumps({"error": "unknown op"}))


def parse_request(raw):
    text = raw.decode("latin-1", "ignore")
    lines = text.split("\r\n")
    req = lines[0] if lines else ""
    parts = req.split(" ")
    path_ = parts[1] if len(parts) > 1 else "/"
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            headers[k.strip().lower()] = v.strip()
    return path_, headers


def serve_conn(conn):
    try:
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = conn.recv(4096)
            if not chunk:
                return
            raw += chunk
        path_, headers = parse_request(raw)
        handle_conn(conn, path_, headers)
    except Exception:
        return
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18093)
    args = ap.parse_args()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(16)
    print("ws range on ws://127.0.0.1:%d/ws (vulnerable) and /ws-secure (fixed)" % args.port)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve_conn, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()