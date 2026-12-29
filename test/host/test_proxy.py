"""Host test of the proxy, with WebSockets: test_proxy.py TUNNEL_HOST

Runs TUNNEL_HOST (tunnel_host.cpp) and plays both of its neighbours: Cloudflare's edge (HTTP/2 without TLS, with
the registration answers of rpc_vectors.h) and the local web server. In Debian 13:

  apt install g++ libnghttp2-dev libcjson-dev python3-h2 python3-websockets
  C=components/cloudflare_tunnel
  gcc -c -o /tmp/roots.o $C/cf_edge_roots.c
  g++ -std=c++20 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -pthread -Itest/host/stubs \\
      -I/usr/include/cjson -o /tmp/tunnel_host test/host/tunnel_host.cpp $C/*.cpp /tmp/roots.o -lnghttp2 -lcjson
  python3 test/host/test_proxy.py /tmp/tunnel_host
"""
import asyncio, base64, json, os, re, socket, sys, time

import h2.config, h2.connection, h2.errors, h2.events
import websockets

HOSTNAME = "device.example.com"
TOKEN = base64.b64encode(json.dumps({"a": "0123456789abcdef" * 2, "t": "00010203-0405-0607-0809-0a0b0c0d0e0f",
                                     "s": base64.b64encode(bytes(36)).decode()}).encode()).decode()


def recorded(name):
    text = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rpc_vectors.h")).read()
    return bytes(int(b, 16) for b in re.findall(r"0x(..)", re.search(rf"\b{name}\[\] = {{(.*?)}}", text, re.S)[1]))


class Edge:
    """Cloudflare's side of the tunnel connection: we are the HTTP/2 client."""
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.h2 = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
        self.queues, self.resets, self.window = {}, {}, asyncio.Event()
        self.h2.initiate_connection()
        self.flush()

    def flush(self):
        self.writer.write(self.h2.data_to_send())

    def open(self, kind=None, path="/", headers=(), method="GET", end=None):
        sid = self.h2.get_next_available_stream_id()
        self.queues[sid] = asyncio.Queue()
        fields = [(":method", method), (":scheme", "https"), (":authority", HOSTNAME), (":path", path)]
        if kind:
            fields.append(("cf-cloudflared-proxy-connection-upgrade", kind))
        self.h2.send_headers(sid, fields + list(headers), end_stream=kind is None if end is None else end)
        self.flush()
        return sid

    async def run(self):
        while data := await self.reader.read(65536):
            for e in self.h2.receive_data(data):
                if isinstance(e, h2.events.DataReceived):
                    self.h2.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
                    self.queues[e.stream_id].put_nowait(e.data)
                elif isinstance(e, h2.events.ResponseReceived):
                    self.queues[e.stream_id].put_nowait(dict(e.headers))
                elif isinstance(e, h2.events.StreamReset):
                    self.resets[e.stream_id] = e.error_code
                    self.queues[e.stream_id].put_nowait(None)
                    self.window.set()
                elif isinstance(e, h2.events.StreamEnded):
                    self.queues[e.stream_id].put_nowait(None)
                elif isinstance(e, (h2.events.WindowUpdated, h2.events.RemoteSettingsChanged)):
                    self.window.set()
            self.flush()

    async def send(self, sid, data):
        data = memoryview(data)
        while data:
            n = min(len(data), self.h2.local_flow_control_window(sid), self.h2.max_outbound_frame_size)
            if n <= 0:
                self.window.clear()
                await self.window.wait()
                continue
            self.h2.send_data(sid, bytes(data[:n]))
            self.flush()
            data = data[n:]

    async def register(self):
        control = self.open("control-stream")
        q, got = self.queues[control], b""
        assert (await q.get())[":status"] == "200"

        async def frame():
            nonlocal got
            while len(got) < 8 or len(got) < 8 + 8 * int.from_bytes(got[4:8], "little"):
                got += await q.get()
            n = 8 + 8 * int.from_bytes(got[4:8], "little")
            one, got = got[:n], got[n:]
            return one
        await frame()  # bootstrap
        await self.send(control, recorded("rpc_bootstrap"))
        await frame()  # finish
        await frame()  # registerConnection
        await self.send(control, recorded("rpc_success"))
        config = self.open("update-configuration")
        await self.send(config, json.dumps({"version": 1, "config": {"ingress": [
            {"hostname": HOSTNAME, "service": "http://localhost:80"}, {"service": "http_status:404"}]}}).encode())
        self.h2.end_stream(config)
        self.flush()
        assert (await self.queues[config].get())[":status"] == "200"
        assert json.loads(await self.queues[config].get()) == {"lastAppliedVersion": 1, "err": None}

    async def answer(self, sid):
        """Status and headers of a response."""
        head = await self.queues[sid].get()
        if head is None:
            return None, {}
        decode = lambda s: base64.b64decode(s + "=" * (-len(s) % 4)).decode()
        pairs = [tuple(map(decode, p.split(":"))) for p in head["cf-cloudflared-response-headers"].split(";") if p]
        return int(head[":status"]), {k.lower(): v for k, v in pairs}

    async def body(self, sid):
        got = b""
        while (data := await self.queues[sid].get()) is not None:
            got += data
        return got

    async def visitor(self, reader, writer):
        """A browser's connection to the public hostname, for the real WebSocket client."""
        head = (await reader.readuntil(b"\r\n\r\n")).decode().split("\r\n")
        headers = [(k.lower(), v.strip()) for k, _, v in (line.partition(":") for line in head[1:-2])]
        sid = self.open("websocket", head[0].split()[1],
                        [(k, v) for k, v in headers if k not in ("connection", "upgrade", "host")])
        status, sent = await self.answer(sid)
        writer.write(f"HTTP/1.1 {101 if status == 200 else status or 502} X\r\n".encode() +
                     "".join(f"{k}: {v}\r\n" for k, v in sent.items()).encode() + b"\r\n")

        async def back():
            while (data := await self.queues[sid].get()) is not None:
                writer.write(data)
                await writer.drain()
            writer.close()
        task = asyncio.create_task(back())
        try:
            while data := await reader.read(65536):
                await self.send(sid, data)
            self.h2.end_stream(sid)
            self.flush()
        except (ConnectionError, h2.exceptions.H2Error):
            pass
        await task


class Origin:
    """The local web server. /ws is a real WebSocket server, the rest is written by hand."""
    def __init__(self):
        self.heads, self.gate, self.taken, self.left = {}, asyncio.Event(), b"", asyncio.Event()

    async def serve(self, reader, writer):
        head = (await reader.readuntil(b"\r\n\r\n")).decode()
        path = head.split()[1]
        self.heads[path] = head
        upgrade = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n"
        if path.startswith("/ws"):
            r, w = await asyncio.open_connection("127.0.0.1", self.ws_port)
            w.write(head.encode())

            async def pipe(a, b):
                try:
                    while data := await a.read(65536):
                        b.write(data)
                        await b.drain()
                except ConnectionError:
                    pass
                b.close()
            return await asyncio.gather(pipe(reader, w), pipe(r, writer))
        if path == "/length":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n" + bytes(100000))
        elif path == "/events":  # chunks with pauses, as web_server's event source
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            for i in range(20):
                await asyncio.sleep(0.02)
                writer.write(b"11\r\n%017.6f\r\n" % time.monotonic())
            writer.write(b"0\r\n\r\n")
        elif path == "/no":
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope")
        elif path == "/early":  # the first bytes come together with the answer
            writer.write(upgrade + b"early")
            await reader.read(1)
        elif path == "/slow":
            writer.write(upgrade)
            await self.gate.wait()
            while data := await reader.read(65536):
                self.taken += data
            self.left.set()
        elif path == "/bye":  # leaves without reading what the client sends
            writer.write(upgrade + b"goodbye")
            await asyncio.sleep(0.05)
            await writer.drain()
        elif path == "/silent":
            await asyncio.sleep(3600)
        writer.close()


async def echo(ws):
    if ws.request.path == "/ws/close":
        return await ws.close(4001, "enough")
    async for message in ws:
        await ws.send(message)


async def test_http(edge, origin):
    sid = edge.open(path="/page?x=1")
    assert (await edge.answer(sid))[0] == 200 and await edge.body(sid) == b"a static page"
    sid = edge.open(path="/length")
    assert (await edge.answer(sid))[0] == 200 and len(await edge.body(sid)) == 100000
    assert "Connection: close\r\n" in origin.heads["/length"] and "Upgrade" not in origin.heads["/length"]
    sid = edge.open(path="/length", method="HEAD")
    assert (await edge.answer(sid))[0] == 200 and await edge.body(sid) == b""


async def test_events(edge, origin):
    sid = edge.open(path="/events")
    assert (await edge.answer(sid))[0] == 200
    late = []
    while data := await edge.queues[sid].get():
        late.append(time.monotonic() - float(data[-17:]))
    assert len(late) == 20 and sorted(late)[10] < 0.02, late


async def test_post(edge, origin):
    # Bodies are dropped, also when they are larger than the window, and don't hold a stream afterwards.
    for _ in range(6):
        sid = edge.open(path="/x", method="POST", end=False)
        assert (await edge.answer(sid))[0] == 405
        await edge.body(sid)
        while sid not in edge.resets:
            await asyncio.sleep(0.01)
        assert edge.resets[sid] == h2.errors.ErrorCodes.NO_ERROR


async def test_websocket(edge, origin):
    async with websockets.connect(f"ws://127.0.0.1:{edge.port}/ws?a=b", subprotocols=["chat"], max_size=None) as ws:
        assert ws.subprotocol == "chat"
        head = origin.heads["/ws?a=b"].lower()
        assert head.count("sec-websocket-version") == head.count("upgrade: websocket") == head.count("connection:") == 1
        for message in "text", b"binary", "", os.urandom(500_000):  # random: it can't be compressed
            await ws.send(message)
            assert await ws.recv() == message
        await (await ws.ping())
        times = []
        for i in range(100):
            start = time.monotonic()
            await ws.send(str(i))
            assert await ws.recv() == str(i)
            times.append(time.monotonic() - start)
        print(f"   round trip {sorted(times)[50] * 1000:.1f} ms")
        assert sorted(times)[50] < 0.02
    assert ws.close_code == 1000


async def test_early_bytes(edge, origin):
    sid = edge.open("websocket", "/early")
    status, headers = await edge.answer(sid)
    assert status == 200 and headers["upgrade"] == "websocket" and headers["connection"] == "Upgrade"
    assert await edge.queues[sid].get() == b"early"
    await edge.send(sid, b"x")
    assert await edge.body(sid) == b""


async def test_server_closes(edge, origin):
    async with websockets.connect(f"ws://127.0.0.1:{edge.port}/ws/close") as ws:
        try:
            await ws.recv()
            assert False
        except websockets.ConnectionClosed:
            assert (ws.close_code, ws.close_reason) == (4001, "enough")
    # It leaves while the client is still sending: its last words arrive, and the client can't hold the stream.
    for _ in range(6):
        sid = edge.open("websocket", "/bye")
        assert (await edge.answer(sid))[0] == 200
        await edge.send(sid, bytes(3000))
        assert await edge.body(sid) == b"goodbye"
        while sid not in edge.resets:
            await asyncio.sleep(0.01)
        assert edge.resets[sid] == h2.errors.ErrorCodes.NO_ERROR


async def test_client_leaves(edge, origin):
    for _ in range(6):  # more than there are streams
        sid = edge.open("websocket", "/slow")
        assert (await edge.answer(sid))[0] == 200
        await edge.send(sid, b"done")
        edge.h2.end_stream(sid)
        edge.flush()
        assert await edge.body(sid) == b""
    # While the server is not reading: what is stuck in the tunnel must not be lost for the connection's window.
    for _ in range(10):
        sid = edge.open("websocket", "/slow")
        assert (await edge.answer(sid))[0] == 200
        task = asyncio.create_task(edge.send(sid, bytes(20_000_000)))
        while edge.h2.local_flow_control_window(sid) or (await asyncio.sleep(0.1), edge.h2.local_flow_control_window(sid))[1]:
            await asyncio.sleep(0.01)
        task.cancel()
        edge.h2.reset_stream(sid)
        edge.flush()
        await asyncio.sleep(0.05)
    await test_http(edge, origin)


async def test_refused(edge, origin):
    for _ in range(6):
        sid = edge.open("websocket", "/no")
        assert (await edge.answer(sid))[0] == 403 and await edge.body(sid) == b"nope"
        await asyncio.sleep(0.15)
    sid = edge.open("websocket", "/silent")  # data before the answer is a protocol error
    await edge.send(sid, b"x")
    assert await edge.answer(sid) == (None, {}) and edge.resets[sid] == h2.errors.ErrorCodes.CANCEL
    sid = edge.open("something-else")
    assert await edge.answer(sid) == (None, {}) and edge.resets[sid] == h2.errors.ErrorCodes.REFUSED_STREAM


async def test_slow_server(edge, origin):
    sid = edge.open("websocket", "/slow")
    assert (await edge.answer(sid))[0] == 200
    sent = os.urandom(20_000_000)
    task = asyncio.create_task(edge.send(sid, sent))
    await asyncio.sleep(1)
    assert not task.done() and edge.h2.local_flow_control_window(sid) == 0
    await test_http(edge, origin)  # it doesn't hold up the others
    origin.gate.set()
    await task
    edge.h2.end_stream(sid)
    edge.flush()
    await origin.left.wait()
    assert origin.taken == sent


async def test_quiet(edge, origin):
    async with websockets.connect(f"ws://127.0.0.1:{edge.port}/ws/quiet", ping_interval=None) as ws:
        await asyncio.sleep(17)  # STREAM_IDLE_MS is 15 s
        await ws.send("still here")
        assert await ws.recv() == "still here"


async def run(test):
    """Each test has its own tunnel, so they can run at the same time."""
    origin, online = Origin(), asyncio.get_running_loop().create_future()

    async def tunnel(reader, writer):
        edge = Edge(reader, writer)
        task = asyncio.create_task(edge.run())
        await edge.register()
        online.set_result(edge)
        await task
    port = lambda server: server.sockets[0].getsockname()[1]
    ws = await websockets.serve(echo, "127.0.0.1", 0, max_size=None,
                                select_subprotocol=lambda _, offered: offered[0] if offered else None)
    origin.ws_port = port(ws)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)  # little room, as on the device
    local = await asyncio.start_server(origin.serve, sock=listener)
    server = await asyncio.start_server(tunnel, "127.0.0.1", 0)
    process = await asyncio.create_subprocess_exec(sys.argv[1], TOKEN, HOSTNAME, str(port(local)), stderr=asyncio.subprocess.PIPE,
                                                   env={**os.environ, "EDGE_PORT": str(port(server))})
    log = asyncio.create_task(process.stderr.read())
    try:
        edge = await asyncio.wait_for(online, 10)
        edge.port = port(await asyncio.start_server(edge.visitor, "127.0.0.1", 0))
        await asyncio.wait_for(test(edge, origin), 40)
        # Every stream is free again, and the connection's window is whole but for what nghttp2 holds back (half).
        for _ in range(100):
            if edge.h2.open_outbound_streams <= 1:
                break
            await asyncio.sleep(0.02)
        assert edge.h2.open_outbound_streams == 1 and edge.h2.outbound_flow_control_window >= 65535 // 2
        assert process.returncode is None
        process.terminate()
        assert await process.wait() == 0  # nothing from the sanitizers
        print("ok", test.__name__)
        return True
    except (Exception, asyncio.TimeoutError) as e:
        if process.returncode is None:
            process.kill()
        print("FAIL", test.__name__, type(e).__name__, e, (await log).decode()[-3000:], sep="\n")
        import traceback; traceback.print_exc()
        return False


async def main():
    tests = [t for name, t in globals().items() if name.startswith("test_") and (len(sys.argv) < 3 or name == sys.argv[2])]
    sys.exit(not all(await asyncio.gather(*map(run, tests))))

asyncio.run(main())
