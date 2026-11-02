#!/usr/bin/env python3
"""
range_smuggle.py [--port 18090]

请求走私（CL.TE desync）自证靶场 —— stdlib only，绑定 127.0.0.1。

结构：front-end（--port）只按 Content-Length 读取请求体、原样转发；back-end（--port+1）
按 Transfer-Encoding: chunked 解析。攻击者同时给两个头 → 前端把整段当 body 转发，后端把
chunked 结束符之后的内容当成【下一个请求】——经典的 CL.TE 请求走私。

  POST /              后端普通入口（返回 BACKEND-OK）
  GET  /admin-smuggled 只有走私进去才能到达的内部端点（返回 SMUGGLED-ADMIN-OK）

探针：skills/request-smuggling/scripts/smuggle_probe.py
"""
import argparse, socket, threading, time

BACKEND_OK = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\nBACKEND-OK\n"
SMUGGLED_OK = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 18\r\nConnection: keep-alive\r\n\r\nSMUGGLED-ADMIN-OK\n"
NOT_FOUND = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nnope\n"


def read_headers(buf, sock):
    """从 buf/sock 读到 header 结束（\r\n\r\n），返回 (header_bytes, rest)。EOF → (None, b"")."""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            return None, b""
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def parse_headers(head):
    lines = head.split(b"\r\n")
    req = lines[0].decode("latin-1") if lines else ""
    hdrs = {}
    for ln in lines[1:]:
        if b":" in ln:
            k, _, v = ln.partition(b":")
            hdrs[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")
    return req, hdrs


def read_chunked(sock, buf):
    """按 chunked 读完整 body，返回 (body, leftover)。leftover = 走私进来的下一请求。"""
    body = b""
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                return body, b""
            buf += chunk
        size_line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return body, buf
        if size == 0:
            # 结束：吃掉可选的 trailer 与最后的 CRLF
            while not buf.startswith(b"\r\n") and b"\r\n" in buf:
                _, _, buf = buf.partition(b"\r\n")
            if buf.startswith(b"\r\n"):
                buf = buf[2:]
            return body, buf
        while len(buf) < size + 2:
            chunk = sock.recv(4096)
            if not chunk:
                return body, b""
            buf += chunk
        body += buf[:size]
        buf = buf[size + 2:]


def read_n(sock, buf, n):
    while len(buf) < n:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf[:n], buf[n:]


def backend_conn(conn):
    """后端：优先 Transfer-Encoding（chunked），否则 Content-Length。"""
    buf = b""
    try:
        while True:
            head, buf = read_headers(buf, conn)
            if head is None:
                return
            req, hdrs = parse_headers(head)
            te = hdrs.get("transfer-encoding", "").lower()
            if "chunked" in te:
                _, buf = read_chunked(conn, buf)
            elif "content-length" in hdrs:
                try:
                    n = int(hdrs["content-length"])
                except ValueError:
                    n = 0
                _, buf = read_n(conn, buf, n)
            target = req.split(" ")[1] if len(req.split(" ")) > 1 else "/"
            if target.startswith("/admin-smuggled"):
                conn.sendall(SMUGGLED_OK)
            elif target.startswith("/"):
                conn.sendall(BACKEND_OK)
            else:
                conn.sendall(NOT_FOUND)
    except Exception:
        return
    finally:
        try:
            conn.close()
        except Exception:
            pass


def backend_serve(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=backend_conn, args=(conn,), daemon=True).start()


def frontend_conn(conn, back_port):
    """前端：只看 Content-Length（忽略 Transfer-Encoding），原样转发并回传响应。"""
    try:
        buf = b""
        head, buf = read_headers(buf, conn)
        if head is None:
            return
        _, hdrs = parse_headers(head)
        if "content-length" in hdrs:
            try:
                n = int(hdrs["content-length"])
            except ValueError:
                n = 0
            body, buf = read_n(conn, buf, n)
        else:
            body = b""
        upstream = socket.create_connection(("127.0.0.1", back_port), timeout=10)
        upstream.sendall(head + b"\r\n\r\n" + body)
        # 把后端的全部响应回传（走私进来的第二个响应也在其中）
        upstream.settimeout(3)
        try:
            while True:
                data = upstream.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except socket.timeout:
            pass
        upstream.close()
    except Exception:
        return
    finally:
        try:
            conn.close()
        except Exception:
            pass


def frontend_serve(port, back_port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=frontend_conn, args=(conn, back_port), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18090, help="front-end 端口（back-end 用 port+1）")
    args = ap.parse_args()
    back_port = args.port + 1
    threading.Thread(target=backend_serve, args=(back_port,), daemon=True).start()
    time.sleep(0.3)
    print("smuggle range: front 127.0.0.1:%d -> back 127.0.0.1:%d" % (args.port, back_port))
    frontend_serve(args.port, back_port)


if __name__ == "__main__":
    main()