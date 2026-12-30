#!/usr/bin/env python3
"""hailstorm agent / pull: copy a drive from another machine to a local image. The source is only ever read.

  remote.py agent SOURCE --key-file K [--listen 127.0.0.1:7979] [--allow 192.168.1.0/24 ...]
  remote.py pull HOST:PORT OUT.img --key-file K [--limit-mbps N]
  remote.py new-key FILE

Both ends prove they hold the key without sending it. Every frame carries a keyed check over a counter and its
bytes. Frames are NOT encrypted: on a network you do not trust, run it through SSH or WireGuard.
Exit: 0 ok, 1 finished with bad ranges or a hash mismatch, 2 refused.
"""
import argparse, datetime, hashlib, hmac, ipaddress, json, os, secrets, socket, socketserver, stat, struct, sys, threading, time

V = 1
MAX_READ = 4 << 20
CHUNK = 1 << 20
MAX_FRAME = MAX_READ + 64
IDLE = 120


def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def refuse(msg):
    print("refused: " + msg, file=sys.stderr)
    sys.exit(2)


class Bad(Exception):
    pass


def load_key(path):
    try:
        st = os.stat(path)
        text = open(path).read().strip()
        key = bytes.fromhex(text)
    except (OSError, ValueError) as e:
        refuse(f"cannot read key file {path}: {e}")
    if len(key) < 32:
        refuse("key is too short: need at least 32 random bytes (64 hex characters). Make one with: new-key FILE")
    if st.st_mode & 0o077:
        print(f"WARNING: {path} is readable by other users; chmod 600 it", file=sys.stderr)
    return key


def new_key(path):
    if os.path.exists(path):
        refuse(f"{path} exists; not overwriting a key")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_hex(32) + "\n")
    print(f"key written to {path} (mode 600). Copy it to the other machine by a channel you trust.")
    return 0


def mac(key, *parts):
    h = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        h.update(struct.pack(">I", len(p)) + p)
    return h.digest()


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        b = sock.recv(n - len(buf))
        if not b:
            raise Bad("connection closed")
        buf += b
    return bytes(buf)


def send_line(sock, obj):
    sock.sendall(json.dumps(obj).encode() + b"\n")


def recv_line(sock, limit=1024):
    buf = bytearray()
    while not buf.endswith(b"\n"):
        if len(buf) >= limit:
            raise Bad("handshake line too long")
        b = sock.recv(1)
        if not b:
            raise Bad("connection closed during the handshake")
        buf += b
    try:
        obj = json.loads(buf)
    except ValueError:
        raise Bad("handshake is not JSON")
    if not isinstance(obj, dict):
        raise Bad("handshake is not an object")
    return obj


class Channel:
    """Framed, authenticated, ordered. One key per direction; a counter in every check stops replay and reordering."""

    def __init__(self, sock, send_key, recv_key):
        self.sock, self.sk, self.rk, self.sn, self.rn = sock, send_key, recv_key, 0, 0

    def send(self, payload):
        tag = mac(self.sk, struct.pack(">Q", self.sn), payload)
        self.sn += 1
        self.sock.sendall(struct.pack(">I", len(payload)) + payload + tag)

    def recv(self):
        n = struct.unpack(">I", recv_exact(self.sock, 4))[0]
        if n > MAX_FRAME:
            raise Bad(f"frame of {n} bytes is over the limit")
        payload, tag = recv_exact(self.sock, n), recv_exact(self.sock, 32)
        if not hmac.compare_digest(tag, mac(self.rk, struct.pack(">Q", self.rn), payload)):
            raise Bad("frame failed its integrity check (changed, replayed or out of order)")
        self.rn += 1
        return payload


def handshake_client(sock, key):
    cn = secrets.token_bytes(32)
    send_line(sock, {"v": V, "cn": cn.hex()})
    r = recv_line(sock)
    try:
        sn, proof = bytes.fromhex(r["sn"]), bytes.fromhex(r["proof"])
    except (KeyError, ValueError, TypeError):
        raise Bad("agent sent a malformed handshake")
    if r.get("v") != V or len(sn) != 32:
        raise Bad("agent speaks another protocol version")
    if not hmac.compare_digest(proof, mac(key, b"server", cn, sn)):
        raise Bad("the agent does not hold our key (wrong key, or not our agent)")
    send_line(sock, {"proof": mac(key, b"client", cn, sn).hex()})
    return Channel(sock, mac(key, b"c2s", cn, sn), mac(key, b"s2c", cn, sn))


def handshake_server(sock, key):
    r = recv_line(sock)
    try:
        cn = bytes.fromhex(r["cn"])
    except (KeyError, ValueError, TypeError):
        raise Bad("malformed hello")
    if r.get("v") != V or len(cn) != 32:
        raise Bad("unsupported protocol version or nonce")
    sn = secrets.token_bytes(32)
    send_line(sock, {"v": V, "sn": sn.hex(), "proof": mac(key, b"server", cn, sn).hex()})
    r = recv_line(sock)
    try:
        proof = bytes.fromhex(r["proof"])
    except (KeyError, ValueError, TypeError):
        raise Bad("malformed proof")
    if not hmac.compare_digest(proof, mac(key, b"client", cn, sn)):
        raise Bad("client does not hold the key")
    return Channel(sock, mac(key, b"s2c", cn, sn), mac(key, b"c2s", cn, sn))


def encryption_hint(head):
    """Names an encrypted container if its signature sits at the very start of the source. Says nothing about partitions inside."""
    if head[3:11] == b"-FVE-FS-":
        return "BitLocker signature at the start of the source"
    if head[:6] == b"LUKS\xba\xbe":
        return "LUKS header at the start of the source"
    return ""


# ------------------------------------------------------------------ agent
class Source:
    def __init__(self, path):
        st = os.stat(path)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISBLK(st.st_mode)):
            refuse("source must be an image file or a block device")
        self.path = os.path.abspath(path)
        self.fd = os.open(path, os.O_RDONLY)                       # read-only: there is no other open of the source
        self.size = os.lseek(self.fd, 0, os.SEEK_END)
        self.head = hashlib.sha256(os.pread(self.fd, min(self.size, CHUNK), 0)).hexdigest()
        self.hint = encryption_hint(os.pread(self.fd, 4096, 0))
        bad = os.environ.get("HAILSTORM_TEST_BAD", "")              # tests only: pretend this byte range cannot be read
        self.bad = tuple(int(x) for x in bad.split("-")) if bad else None
        self._hash, self._lock = None, threading.Lock()

    def read(self, off, n):
        if self.bad and off < self.bad[1] and off + n > self.bad[0]:
            raise OSError("injected read error")
        return os.pread(self.fd, n, off)

    def sha256(self):
        with self._lock:
            if self._hash is None:
                h, off = hashlib.sha256(), 0
                while off < self.size:
                    b = os.pread(self.fd, CHUNK, off)
                    if not b:
                        break
                    h.update(b)
                    off += len(b)
                self._hash = h.hexdigest()
            return self._hash


def serve(source, key, host, port, allow, log_path=None):
    src = Source(source)
    nets = [ipaddress.ip_network(a, strict=False) for a in allow]
    lock = threading.Lock()

    def log(text):
        line = f"{utc()} {text}"
        with lock:
            print(line, flush=True)
            if log_path:
                with open(log_path, "a") as f:
                    f.write(line + "\n")

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            peer = self.client_address[0]
            ip = ipaddress.ip_address(peer)
            if not any(ip in n for n in nets):
                log(f"refused {peer}: address not in --allow")
                return
            self.request.settimeout(IDLE)
            try:
                ch = handshake_server(self.request, key)
            except (Bad, OSError) as e:
                time.sleep(1)                                        # slow down guessing
                log(f"refused {peer}: {e}")
                return
            log(f"connected {peer}")
            served = reads = 0
            try:
                while True:
                    try:
                        req = json.loads(ch.recv())
                        op = req.get("op") if isinstance(req, dict) else None
                    except ValueError:
                        ch.send(b"\x02" + b"request is not JSON")
                        continue
                    if op == "info":
                        ch.send(b"\x00" + json.dumps({"size": src.size, "name": os.path.basename(src.path), "head_sha256": src.head,
                                                      "encryption_hint": src.hint, "max_read": MAX_READ}).encode())
                    elif op == "read":
                        off, n = req.get("off"), req.get("len")
                        if not (isinstance(off, int) and isinstance(n, int)) or isinstance(off, bool) or off < 0 or n <= 0 or n > MAX_READ or off + n > src.size:
                            ch.send(b"\x02" + b"read outside the source or over the size limit")
                            log(f"refused request from {peer}: read off={off} len={n}")
                            continue
                        try:
                            data = src.read(off, n)
                            if len(data) != n:
                                raise OSError(f"short read: {len(data)} of {n}")
                            ch.send(b"\x00" + data)
                            served += n
                            reads += 1
                        except OSError as e:
                            ch.send(b"\x01" + str(e).encode()[:200])
                            log(f"read error for {peer} at {off}+{n}: {e}")
                    elif op == "sha256":
                        ch.send(b"\x00" + src.sha256().encode())
                    elif op == "bye":
                        ch.send(b"\x00")
                        break
                    else:
                        ch.send(b"\x02" + b"unknown operation")          # there is no write operation
            except (Bad, OSError) as e:
                log(f"session with {peer} ended: {e}")
            log(f"closed {peer}: {reads} reads, {served} bytes served")

    class S(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = S((host, port), H)
    log(f"agent serving {src.path} ({src.size} bytes, read-only) on {host}:{srv.server_address[1]}; allowed: {', '.join(map(str, nets))}"
        + ("" if host in ("127.0.0.1", "::1", "localhost") else "; frames are authenticated but NOT encrypted"))
    return srv, src


# ------------------------------------------------------------------ pull
def ask(ch, obj):
    ch.send(json.dumps(obj).encode())
    r = ch.recv()
    return r[0], r[1:]


def merge(ranges):
    out = []
    for s, e in sorted(ranges):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return out


def save_map(path, m):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(m, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def pull(addr, out, key, limit_mbps=0, stop_after=None):
    host, _, port = addr.rpartition(":")
    out = os.path.abspath(out)
    part, mpath = out + ".part", out + ".map"
    if os.path.exists(out):
        refuse(f"{out} exists; not overwriting an image")
    try:
        sock = socket.create_connection((host, int(port)), timeout=30)
    except (OSError, ValueError) as e:
        refuse(f"cannot connect to {addr}: {e}")
    sock.settimeout(IDLE)
    try:
        ch = handshake_client(sock, key)
        st, body = ask(ch, {"op": "info"})
        info = json.loads(body)
    except (Bad, OSError, ValueError) as e:
        refuse(str(e))
    size = info["size"]
    m = {"v": 1, "size": size, "head_sha256": info["head_sha256"], "done": [], "bad": [], "agent": addr, "started": utc()}
    if os.path.exists(mpath) and os.path.exists(part):
        old = json.load(open(mpath))
        if old.get("size") != size or old.get("head_sha256") != info["head_sha256"]:
            refuse("the map belongs to a different source (size or first megabyte differs). Not resuming; move the old .part and .map away.")
        m = old
        print(f"resuming: {sum(e - s for s, e in m['done']):,} of {size:,} bytes already copied")
    elif os.path.exists(part) or os.path.exists(mpath):
        refuse("found a .part without its .map (or the reverse); move them away first")
    free = os.statvfs(os.path.dirname(out)).f_bavail * os.statvfs(os.path.dirname(out)).f_frsize
    have = sum(e - s for s, e in m["done"])
    if free < size - have + (64 << 20) and stop_after is None:
        refuse(f"not enough room: {size - have:,} bytes to copy, {free:,} free")
    if info.get("encryption_hint"):
        print("note: " + info["encryption_hint"] + ". The image will be the encrypted bytes; unlock a copy with a lawful key before recovery.")
    fd = os.open(part, os.O_RDWR | os.O_CREAT, 0o600)
    os.ftruncate(fd, size)
    done, bad = merge(m["done"]), merge(m["bad"])
    t0, got, since = time.monotonic(), 0, 0
    try:
        pos = 0
        todo = []
        for s, e in done + bad + [[size, size]]:
            if s > pos:
                todo.append((pos, s))
            pos = max(pos, e)
        todo = [(s, e) for s, e in sorted(todo) if e > s]
        for s, e in todo:
            off = s
            while off < e:
                n = min(CHUNK, e - off)
                st, body = ask(ch, {"op": "read", "off": off, "len": n})
                if st == 0 and len(body) == n:
                    os.pwrite(fd, body, off)                           # only bytes that passed the frame check reach the image
                    done = merge(done + [[off, off + n]])
                elif st == 1:
                    os.pwrite(fd, b"\0" * n, off)
                    bad = merge(bad + [[off, off + n]])
                    print(f"bad range {off}+{n}: {body.decode(errors='replace')}", file=sys.stderr)
                else:
                    raise Bad("agent refused a read: " + body.decode(errors="replace"))
                off += n
                got += n
                since += n
                if since >= 32 * CHUNK:
                    os.fsync(fd)
                    m["done"], m["bad"] = done, bad
                    save_map(mpath, m)
                    since = 0
                if limit_mbps:
                    ahead = got / (limit_mbps * 125000.0) - (time.monotonic() - t0)
                    if ahead > 0:
                        time.sleep(ahead)
                if stop_after is not None and got >= stop_after:
                    raise KeyboardInterrupt
    except (Bad, OSError, KeyboardInterrupt) as e:
        os.fsync(fd)
        os.close(fd)
        m["done"], m["bad"] = done, bad
        save_map(mpath, m)
        why = "stopped" if isinstance(e, KeyboardInterrupt) else str(e)
        print(f"interrupted: {why}. {sum(b - a for a, b in done):,} bytes are safe in {part}; run the same command to resume.", file=sys.stderr)
        return 1
    os.fsync(fd)
    m["done"], m["bad"] = done, bad
    save_map(mpath, m)
    h, off = hashlib.sha256(), 0
    while off < size:
        b = os.pread(fd, CHUNK, off)
        h.update(b)
        off += len(b)
    os.close(fd)
    local = h.hexdigest()
    try:
        st, body = ask(ch, {"op": "sha256"})
        remote = body.decode() if st == 0 else ""
        ask(ch, {"op": "bye"})
    except (Bad, OSError) as e:
        remote = ""
        print(f"could not get the agent's hash: {e}", file=sys.stderr)
    sock.close()
    secs = max(time.monotonic() - t0, 1e-6)
    badbytes = sum(e - s for s, e in bad)
    if bad:
        verdict = "not checked: the image has zero-filled bad ranges, so it cannot equal the source"
    elif not remote:
        verdict = "not checked: the agent's hash was not received"
    else:
        verdict = "pass" if remote == local else "FAIL: the image differs from the source (did the source change during the pull?)"
    os.replace(part, out)
    report = {"image": out, "size": size, "sha256": local, "agent_sha256": remote, "hash_check": verdict, "bad_ranges": bad, "bad_bytes": badbytes,
              "agent": addr, "source_name": info.get("name"), "encryption_hint": info.get("encryption_hint", ""), "started": m["started"], "finished": utc(),
              "bytes_this_run": got, "seconds_this_run": round(secs, 2), "integrity": "every frame checked with HMAC-SHA256; frames not encrypted"}
    with open(out + ".pull.json", "w") as f:
        json.dump(report, f, indent=1)
    os.remove(mpath)
    print(f"image: {out}\nsize: {size:,} bytes   SHA-256: {local}\nhash check against the agent: {verdict}\n"
          f"bad ranges: {len(bad)} ({badbytes:,} bytes, zero-filled)\nthis run: {got:,} bytes in {secs:.1f} s ({got / secs / 125000:.1f} Mbit/s)\nreport: {out}.pull.json")
    return 0 if verdict == "pass" else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("agent")
    a.add_argument("source")
    a.add_argument("--key-file", required=True)
    a.add_argument("--listen", default="127.0.0.1:7979")
    a.add_argument("--allow", action="append", default=[], help="address or network allowed to connect (repeatable). Default: this machine only")
    a.add_argument("--log")
    p = sub.add_parser("pull")
    p.add_argument("addr")
    p.add_argument("out")
    p.add_argument("--key-file", required=True)
    p.add_argument("--limit-mbps", type=float, default=0)
    p.add_argument("--stop-after-bytes", type=int, help=argparse.SUPPRESS)        # tests only: stop as if interrupted
    k = sub.add_parser("new-key")
    k.add_argument("file")
    o = ap.parse_args()
    if o.cmd == "new-key":
        sys.exit(new_key(o.file))
    key = load_key(o.key_file)
    if o.cmd == "pull":
        sys.exit(pull(o.addr, o.out, key, o.limit_mbps, o.stop_after_bytes))
    host, _, port = o.listen.rpartition(":")
    srv, _ = serve(o.source, key, host or "127.0.0.1", int(port), o.allow or ["127.0.0.1/32", "::1/128"], o.log)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
