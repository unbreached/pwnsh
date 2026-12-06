from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import secrets
import shlex
from dataclasses import dataclass
from pathlib import Path

from ._scan import StreamScanner
from .config import LOOT_DIR, MAX_COLLECT_BYTES
from .session import Session
from .vault import LootVault


def _split_markers() -> tuple[str, str, str]:
    """A fresh (begin, end, shell-literal-template) trio for bounding output.

    The two markers are returned in their *contiguous* form — ``@@<tok>B@@`` /
    ``@@<tok>E@@`` — which is how they appear in the target's stdout. The command
    we send writes them split across two adjacent shell string literals
    (``echo "@@""<tok>B@@"``) so the marker is contiguous ONLY in the output,
    never in a command line a PTY echoes back. Searching for the contiguous form
    therefore locks onto the real output and ignores the echo — without this a
    ``/get`` or ``/put`` over a PTY-upgraded shell captures echoed command text
    instead of the file (see RemoteLister in complete.py, same trick).
    """
    tok = secrets.token_hex(4)
    return f"@@{tok}B@@", f"@@{tok}E@@", tok


def _echo_marker(tok: str, suffix: str) -> str:
    """A shell ``echo`` that prints a contiguous marker but shows up split (and
    so un-matchable) in a PTY's command echo. ``suffix`` is ``B`` or ``E``."""
    return f'echo "@@""{tok}{suffix}@@"'


@dataclass
class TransferResult:
    ok: bool
    path: Path | None = None
    sha256: str = ""
    message: str = ""


class Collector:
    """Collects incoming bytes until two sentinels are seen, returns the span between.

    Scans the raw byte buffer incrementally (see :mod:`pwnsh._scan`) so a large
    ``/get`` doesn't re-decode the whole payload on every read.
    """

    def __init__(
        self, session: Session, begin: str, end: str, max_bytes: int | None = MAX_COLLECT_BYTES
    ) -> None:
        self.session = session
        self._begin = begin.encode()
        self._end = end.encode()
        self._scan = StreamScanner()
        self._begin_at = -1
        self._done = asyncio.Event()
        self._payload = ""
        self._max_bytes = max_bytes
        self.overflow = False

    def _on_data(self, s: Session, data: bytes) -> None:
        self._scan.feed(data)
        # Bound memory: a target that streams forever without sending the end
        # marker must not grow this buffer without limit (honeypot / flood).
        if self._max_bytes is not None and len(self._scan.buf) > self._max_bytes:
            self.overflow = True
            self._done.set()
            return
        if self._begin_at < 0:
            i = self._scan.find(self._begin)
            if i < 0:
                return
            self._begin_at = i + len(self._begin)
        stop = self._scan.find(self._end, self._begin_at, streaming=True)
        if stop < 0:
            return
        self._payload = self._scan.text(self._begin_at, stop)
        self._done.set()

    async def wait(self, timeout: float) -> str | None:
        self.session.add_data_hook(self._on_data)
        try:
            try:
                await asyncio.wait_for(self._done.wait(), timeout=timeout)
                return self._payload
            except TimeoutError:
                return None
        finally:
            self.session.remove_data_hook(self._on_data)


async def put_file(
    session: Session,
    local: Path,
    remote: str | None = None,
    timeout: float = 30.0,
) -> TransferResult:
    local = local.expanduser().resolve()
    if not local.is_file():
        return TransferResult(False, message=f"no such file: {local}")
    payload = local.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    b64 = base64.b64encode(payload).decode()

    remote_path = remote or local.name
    q_remote = shlex.quote(remote_path)
    begin, done, tok = _split_markers()

    eot = "PWX_EOT_" + secrets.token_hex(4)
    # The begin/done markers bound the sha256 output and are PTY-echo-proof (see
    # _split_markers). They are NOT the heredoc delimiter: the old code reused
    # the heredoc tag as the collector's begin, which a PTY echoes back verbatim,
    # so the collector locked onto the echo and silently skipped verification.
    cmd = (
        f"(base64 -d > {q_remote} 2>/dev/null || "
        f"openssl base64 -d -A > {q_remote} 2>/dev/null) <<'{eot}'\n"
        f"{b64}\n"
        f"{eot}\n"
        f"{_echo_marker(tok, 'B')}; "
        f"(command -v sha256sum >/dev/null && sha256sum {q_remote}) "
        f"|| (command -v shasum >/dev/null && shasum -a 256 {q_remote}) "
        f"|| (command -v openssl >/dev/null && openssl dgst -sha256 {q_remote}); "
        f"{_echo_marker(tok, 'E')}\n"
    )
    collector = Collector(session, begin=begin, end=done)
    await session.send(cmd.encode())
    tail = await collector.wait(timeout)
    if collector.overflow:
        return TransferResult(False, message="target flooded the confirmation channel - aborted")
    if tail is None:
        return TransferResult(False, message="timed out waiting for upload confirmation")
    remote_digest = _extract_sha256(tail)
    if remote_digest and remote_digest != digest:
        return TransferResult(
            False,
            sha256=digest,
            message=f"sha256 mismatch: local={digest[:12]} remote={remote_digest[:12]}",
        )
    return TransferResult(
        True,
        path=Path(remote_path),
        sha256=digest,
        message=f"uploaded {len(payload)} B → {remote_path}"
        + (" (sha256 ok)" if remote_digest else " (no sha256 tool on target)"),
    )


async def get_file(
    session: Session,
    remote: str,
    timeout: float = 60.0,
) -> TransferResult:
    begin, end, tok = _split_markers()
    mid = f"@@{tok}M@@"
    q_remote = shlex.quote(remote)
    # Split markers (see _split_markers): without them a PTY-upgraded shell
    # echoes the command back and the collector captures the echoed command text
    # — which base64-decodes to a corrupt file — instead of the real output.
    # The target also hashes the file; we re-hash what we decoded and compare, so
    # a truncated or mangled transfer is caught instead of landing silently in
    # loot. The digest is bounded by its own mid-marker so it never contaminates
    # the base64 (which shares no characters with "@@...@@").
    cmd = (
        f"{_echo_marker(tok, 'B')}; "
        f"(base64 -w0 {q_remote} 2>/dev/null "
        f"|| base64 {q_remote} 2>/dev/null "
        f"|| openssl base64 -A -in {q_remote} 2>/dev/null); "
        f"echo; {_echo_marker(tok, 'M')}; "
        f"(command -v sha256sum >/dev/null && sha256sum {q_remote}) "
        f"|| (command -v shasum >/dev/null && shasum -a 256 {q_remote}) "
        f"|| (command -v openssl >/dev/null && openssl dgst -sha256 {q_remote}); "
        f"{_echo_marker(tok, 'E')}\n"
    )
    collector = Collector(session, begin=begin, end=end)
    await session.send(cmd.encode())
    body = await collector.wait(timeout)
    if collector.overflow:
        return TransferResult(
            False,
            message=f"download exceeded {MAX_COLLECT_BYTES // (1024 * 1024)} MiB without "
            "an end marker - aborted (honeypot, or wrong/endless file?)",
        )
    if body is None:
        return TransferResult(False, message="timed out waiting for download data")
    # The remote sha256 (if the target had a tool) sits after the mid-marker.
    b64_part, _sep, sha_part = body.partition(mid)
    remote_digest = _extract_sha256(sha_part) if _sep else ""
    b64_blob = "".join(b64_part.split())
    if not b64_blob:
        return TransferResult(False, message=f"remote file empty or unreadable: {remote}")
    try:
        payload = base64.b64decode(b64_blob, validate=False)
    except Exception as e:
        return TransferResult(False, message=f"base64 decode failed: {e}")
    digest = hashlib.sha256(payload).hexdigest()
    if remote_digest and remote_digest != digest:
        return TransferResult(
            False,
            sha256=digest,
            message=f"sha256 mismatch: target={remote_digest[:12]} decoded={digest[:12]} "
            "- transfer corrupted, nothing saved",
        )
    # `Path(remote).name` strips any directory components, so the target can't
    # steer the write outside the loot dir. Guard the degenerate cases where it
    # is empty or a dot-component (remote was "/", "..", or "foo/..") so we never
    # try to clobber the loot dir itself.
    name = Path(remote).name
    if name in ("", ".", ".."):
        name = f"download-{session.id:04d}.bin"
    loot_dir = LOOT_DIR / f"session-{session.id:04d}"
    host = session.fingerprint.hostname or session.remote[0]
    try:
        # Content-addressed store: dedup identical bytes across hosts/sessions,
        # then hardlink a named copy into the per-session loot dir for convenience.
        vault = LootVault()
        stored = vault.store(
            payload, host=host, session_id=session.id, remote_path=remote, name=name
        )
        loot_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(loot_dir, 0o700)
        dest = loot_dir / name
        linked = vault.link_into(dest, stored.sha256)
    except OSError as e:
        return TransferResult(False, sha256=digest, message=f"cannot write loot: {e}")
    # If the named hardlink/copy couldn't be placed, the bytes are still safe in
    # the content-addressed store — report that path rather than a dest that was
    # never written.
    final = linked or stored.path
    where = "dedup - already in vault" if stored.deduped else "new in vault"
    verify = " (sha256 ok)" if remote_digest else " (no sha256 tool on target)"
    return TransferResult(
        True,
        path=final,
        sha256=digest,
        message=f"downloaded {len(payload)} B -> {final} ({where}){verify}",
    )


def _extract_sha256(text: str) -> str:
    for token in text.split():
        token = token.strip()
        if len(token) == 64 and all(c in "0123456789abcdef" for c in token.lower()):
            return token.lower()
    return ""
