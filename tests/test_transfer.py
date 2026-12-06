from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import re

from pwnsh.listener import TCPListener
from pwnsh.session import SessionRegistry
from pwnsh.transfer import get_file, put_file

# The target markers are emitted so they are only contiguous in OUTPUT, never in
# a command a PTY echoes back (transfer._split_markers). The scripted peers below
# therefore (a) echo every received command verbatim — like a PTY-upgraded shell —
# and (b) emit the real reply with the markers in their contiguous @@<tok>B@@ form,
# extracting <tok> from the split "@@""<tok>B@@" the command actually carries. If
# the collector ever locked onto the echo again, these tests would capture command
# text and fail.
_TOK_RE = re.compile(r'@@""([0-9a-f]+)B@@')


async def _run_peer(free_port, reply_for, call):
    reg = SessionRegistry()
    listener = TCPListener(reg, host="127.0.0.1", port=free_port)
    await listener.start()
    try:
        r, w = await asyncio.open_connection("127.0.0.1", free_port)

        async def scripted():
            buf = b""
            replied = False
            try:
                while True:
                    data = await r.read(8192)
                    if not data:
                        return
                    w.write(data)          # echo like a PTY
                    await w.drain()
                    buf += data
                    if not replied:
                        m = _TOK_RE.search(buf.decode(errors="replace"))
                        if m:
                            reply = reply_for(m.group(1))
                            if reply is not None:
                                w.write(reply)
                                await w.drain()
                                replied = True
            except (asyncio.CancelledError, ConnectionResetError, OSError):
                pass

        t = asyncio.create_task(scripted())
        await asyncio.sleep(0.1)
        s = reg.all()[0]
        res = await call(s)
        t.cancel()
        with contextlib.suppress(BaseException):
            await t
        w.close()
        with contextlib.suppress(Exception):
            await w.wait_closed()
        return res, s.id
    finally:
        await listener.stop()


def test_put_roundtrip_verifies_sha256_even_through_a_pty_echo(tmp_path, free_port):
    payload = b"A" * 2048 + b"\nB" * 1024
    local = tmp_path / "upload.bin"
    local.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    def reply_for(tok):
        return (f"@@{tok}B@@\n{digest}  /tmp/out.bin\n@@{tok}E@@\n").encode()

    res, _ = asyncio.run(
        _run_peer(free_port, reply_for, lambda s: put_file(s, local, remote="/tmp/out.bin", timeout=5.0))
    )
    assert res.ok, res.message
    assert res.sha256 == digest
    assert "sha256 ok" in res.message


def test_put_reports_mismatch_when_remote_digest_differs(tmp_path, free_port):
    local = tmp_path / "upload.bin"
    local.write_bytes(b"hello world")

    def reply_for(tok):
        bad = "0" * 64
        return (f"@@{tok}B@@\n{bad}  /tmp/out.bin\n@@{tok}E@@\n").encode()

    res, _ = asyncio.run(
        _run_peer(free_port, reply_for, lambda s: put_file(s, local, remote="/tmp/out.bin", timeout=5.0))
    )
    assert not res.ok
    assert "sha256 mismatch" in res.message


def test_get_roundtrip_lands_in_loot_through_a_pty_echo(loot_dir, free_port):
    payload = b"pretend /etc/passwd line\n" * 20
    digest = hashlib.sha256(payload).hexdigest()

    def reply_for(tok):
        # Full reply: base64, the mid-marker, then the target's own sha256 line.
        b64 = base64.b64encode(payload).decode()
        return (
            f"@@{tok}B@@\n{b64}\n\n@@{tok}M@@\n{digest}  /etc/passwd\n@@{tok}E@@\n"
        ).encode()

    res, sid = asyncio.run(
        _run_peer(free_port, reply_for, lambda s: get_file(s, "/etc/passwd", timeout=5.0))
    )
    assert res.ok, res.message
    assert res.path is not None
    assert res.path.read_bytes() == payload
    assert res.sha256 == digest
    assert "sha256 ok" in res.message
    assert res.path.parent.name == f"session-{sid:04d}"


def test_get_rejects_a_transfer_whose_remote_sha256_disagrees(loot_dir, free_port):
    payload = b"these are the bytes that actually arrived\n" * 5

    def reply_for(tok):
        # Target claims a different digest than the bytes decode to: corruption.
        b64 = base64.b64encode(payload).decode()
        wrong = "0" * 64
        return (
            f"@@{tok}B@@\n{b64}\n\n@@{tok}M@@\n{wrong}  /etc/x\n@@{tok}E@@\n"
        ).encode()

    res, _ = asyncio.run(
        _run_peer(free_port, reply_for, lambda s: get_file(s, "/etc/x", timeout=5.0))
    )
    assert not res.ok
    assert "sha256 mismatch" in res.message
    # Nothing landed in the per-session loot dir.
    assert not list(loot_dir.glob("session-*/*"))


def test_get_with_dotdot_remote_uses_a_safe_loot_name(loot_dir, free_port):
    """`/get x/..` has Path.name == '..'; the old code wrote to LOOT_DIR/'..'
    (the loot dir itself), link failed, yet it reported success at that path.
    A dot-component must fall back to a generated name."""
    payload = b"rootish contents\n"

    def reply_for(tok):
        b64 = base64.b64encode(payload).decode()
        return (f"@@{tok}B@@\n{b64}\n@@{tok}E@@\n").encode()

    res, sid = asyncio.run(
        _run_peer(free_port, reply_for, lambda s: get_file(s, "x/..", timeout=5.0))
    )
    assert res.ok, res.message
    assert res.path is not None
    assert res.path.name == f"download-{sid:04d}.bin"
    assert res.path.read_bytes() == payload


def test_collector_aborts_instead_of_buffering_a_flood():
    """A target that streams past the cap without an end marker must abort, not
    grow the buffer without bound (OOM guard)."""
    from pwnsh.transfer import Collector

    class FakeSession:
        def add_data_hook(self, h):
            self._h = h

        def remove_data_hook(self, h):
            pass

    async def go():
        s = FakeSession()
        c = Collector(s, begin="@@B@@", end="@@E@@", max_bytes=1024)

        async def feed():
            await asyncio.sleep(0.01)
            c._on_data(s, b"y" * 4096)  # over the cap, no end marker

        asyncio.create_task(feed())
        await c.wait(timeout=2.0)
        return c.overflow

    assert asyncio.run(go()) is True


def test_put_fails_cleanly_on_missing_file(tmp_path, free_port):
    async def go():
        reg = SessionRegistry()
        listener = TCPListener(reg, host="127.0.0.1", port=free_port)
        await listener.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", free_port)
            await asyncio.sleep(0.1)
            s = reg.all()[0]
            res = await put_file(s, tmp_path / "nope.bin", timeout=2.0)
            w.close()
            with contextlib.suppress(Exception):
                await w.wait_closed()
            return res
        finally:
            await listener.stop()

    res = asyncio.run(go())
    assert not res.ok
    assert "no such file" in res.message


def test_get_timeout_when_target_silent(free_port):
    async def go():
        reg = SessionRegistry()
        listener = TCPListener(reg, host="127.0.0.1", port=free_port)
        await listener.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", free_port)
            await asyncio.sleep(0.1)
            s = reg.all()[0]
            res = await get_file(s, "/etc/anything", timeout=0.3)
            w.close()
            with contextlib.suppress(Exception):
                await w.wait_closed()
            return res
        finally:
            await listener.stop()

    res = asyncio.run(go())
    assert not res.ok and "timed out" in res.message
