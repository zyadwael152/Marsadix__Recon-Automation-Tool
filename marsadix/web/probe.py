"""
Thin async wrappers around httpx and katana.

Both tools send traffic to the target. `rate_limit` (requests per second) is
passed straight to their `-rl` flag. It matters more than it looks: without it
httpx and katana both default to 150 requests/second, far more than the
config.toml / --rate value the user asked for would suggest, and enough to
knock over a small server. (Flags checked against httpx v1.12 and katana v1.8.)

What to expect from the number: it is the tools' own limiter, so it is an
AVERAGE. Measured against a local server with -rl 5, the busiest 1-second
window still saw 9-10 requests (about 2x), while without the flag the same run
peaked at 30-36 req/s. Treat --rate as "about N per second, short bursts up to
roughly 2N", and pick a lower number for fragile targets.
"""

import asyncio
import json
import logging
import os
import time
from contextlib import suppress
from typing import List, Optional, Set
from dataclasses import dataclass
from ..core import limits, toolstatus
from ..core.aproc import MAX_OUTPUT_BYTES, kill_process
from ..core.childenv import child_env
@dataclass
class CrawlRecord:
    url: str
    status_code: int = None
    content_type: str = ""
    parent_url: str = None
    source: str = "katana"


@dataclass
class VerifyRecord:
    url: str
    status_code: int = None
    content_type: str = ""
    location: str = ""
    final_url: str = ""
    ip: str = None
    title: str = ""


@dataclass
class ArchiveRecord:
    url: str
    source: str
    status_code: int = None
    mime_type: str = ""
logger = logging.getLogger(__name__)


# New process group (POSIX) so that kill_process() also stops anything the tool spawned.
_SPAWN_EXTRA = {"start_new_session": True} if os.name == "posix" else {}


def _rate_args(rate_limit: Optional[int]) -> List[str]:
    return ["-rl", str(int(rate_limit))] if rate_limit else []


async def _read_all(stream, sink: List[bytes], limit: Optional[int] = None, on_limit=None) -> None:
    """
    Drain one pipe into `sink` until EOF (or until the task is cancelled).

    `limit`: stop storing after this many bytes (the tool is stopped through
    `on_limit`) so a tool that prints gigabytes cannot exhaust memory. The pipe
    is still drained so the tool never blocks on a full pipe.
    """
    if stream is None:
        return
    size = 0
    capped = False
    while True:
        chunk = await stream.read(65536)
        if not chunk:
            return
        if limit is not None:
            room = limit - size
            if room <= 0:
                chunk = b""
            elif len(chunk) > room:
                chunk = chunk[:room]
            if not capped and size + len(chunk) >= limit:
                capped = True
                if on_limit is not None:
                    on_limit()
        if chunk:
            sink.append(chunk)
            size += len(chunk)


async def _feed_stdin(process, input_data: bytes) -> None:
    """Write the tool's input and close stdin, tolerating an early exit."""
    stdin = process.stdin
    if stdin is None:
        return
    try:
        if input_data:
            stdin.write(input_data)
            await stdin.drain()
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        with suppress(Exception):
            stdin.close()


async def _communicate_with_partial(process, input_data: bytes, timeout: int):
    """
    Like process.communicate(), but keep whatever was streamed before a timeout.

    communicate() buffers internally, so cancelling it on TimeoutError throws
    away every line the tool had already printed -- exactly the preliminary
    discovery data a recon pipeline wants to keep. Here stdout/stderr are read
    concurrently, so after kill() we can still parse the partial output.

    Returns (stdout, stderr, timed_out).
    """
    stdout_parts: List[bytes] = []
    stderr_parts: List[bytes] = []
    readers = [
        asyncio.create_task(_read_all(process.stdout, stdout_parts, MAX_OUTPUT_BYTES,
                                      lambda: kill_process(process))),
        asyncio.create_task(_read_all(process.stderr, stderr_parts, 1024 * 1024)),
    ]
    writer = asyncio.create_task(_feed_stdin(process, input_data))
    timed_out = False
    try:
        await asyncio.wait_for(process.wait(), timeout=timeout)
    except asyncio.TimeoutError:
        timed_out = True
        kill_process(process)
        await process.wait()
    except BaseException:
        # Cancelled (Ctrl+C, the scan was aborted): the tool must not outlive us.
        kill_process(process)
        with suppress(BaseException):
            await asyncio.wait_for(process.wait(), timeout=5)
        raise
    finally:
        if not writer.done():
            writer.cancel()
        with suppress(asyncio.CancelledError):
            await writer
        # A killed child normally closes its pipes immediately. Bound the wait
        # anyway: a grandchild can inherit the pipe and keep it open forever.
        try:
            await asyncio.wait_for(
                asyncio.gather(*readers, return_exceptions=True), timeout=5)
        except asyncio.TimeoutError:
            for task in readers:
                task.cancel()
            await asyncio.gather(*readers, return_exceptions=True)
    return b"".join(stdout_parts), b"".join(stderr_parts), timed_out


def _record_exec(name: str, process, stdout: bytes, stderr: bytes, timed_out: bool) -> None:
    """Tell core/toolstatus how the run went (timeout / output cut off / crash / ok)."""
    if timed_out:
        toolstatus.record(name, "timeout", f"{len(stdout)} bytes of output kept")
    elif len(stdout) >= MAX_OUTPUT_BYTES:
        toolstatus.record(name, "truncated", "output limit reached")
    elif getattr(process, "returncode", None) not in (0, None) and not stdout.strip():
        toolstatus.record(name, "failed", f"exit {getattr(process, 'returncode', None)}")
    else:
        toolstatus.record(name, "ok")


GAU_MAX_URLS = 100_000
GAU_MAX_OUTPUT_BYTES = 20 * 1024 * 1024


async def run_gau(domain: str, timeout: int = 180) -> Optional[List[str]]:
    """Collect archived URLs passively with gau. None means the binary is absent.

    Output is streamed and bounded so a very large archive result cannot consume
    unbounded memory. gau queries archive providers; it does not crawl the target.
    """
    import shutil
    from urllib.parse import urlsplit, urlunsplit

    if shutil.which("gau") is None:
        logger.info("[-] gau is not installed - archived URL collection skipped.")
        return None

    try:
        process = await asyncio.create_subprocess_exec(
            "gau", domain, "--subs", "--threads", "5", "--timeout", "30", "--retries", "2",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            limit=1024 * 1024, env=child_env(), **_SPAWN_EXTRA,
        )
    except Exception as exc:
        logger.warning("[-] Could not start gau: %s", type(exc).__name__)
        toolstatus.record("gau", "failed", f"could not start: {type(exc).__name__}")
        return []

    urls = set()
    output_bytes = 0
    truncated = False

    async def collect():
        nonlocal output_bytes, truncated
        assert process.stdout is not None
        while True:
            line = await process.stdout.readline()
            if not line:
                break
            output_bytes += len(line)
            if output_bytes > GAU_MAX_OUTPUT_BYTES or len(urls) >= GAU_MAX_URLS:
                truncated = True
                kill_process(process)
                break
            raw = line.decode("utf-8", errors="replace").strip()
            if not raw or len(raw) > 16_384:
                continue
            try:
                parts = urlsplit(raw)
                host = parts.hostname
                if parts.scheme.lower() not in {"http", "https"} or not host:
                    continue
                if parts.username or parts.password:
                    continue
                # Drop fragments: they are client-side and do not identify a
                # distinct HTTP resource. Keep query strings as endpoint evidence.
                normalized = urlunsplit((parts.scheme.lower(), parts.netloc.lower(),
                                         parts.path or "/", parts.query, ""))
                urls.add(normalized)
            except ValueError:
                continue

    timed_out = False
    try:
        await asyncio.wait_for(collect(), timeout=max(1, int(limits.cap_timeout(timeout))))
    except asyncio.TimeoutError:
        truncated = timed_out = True
        kill_process(process)
    except BaseException:
        kill_process(process)                 # cancelled: do not leave gau running
        raise
    finally:
        with suppress(BaseException):
            await asyncio.wait_for(process.wait(), timeout=5)

    if truncated:
        logger.warning("[-] gau output was bounded by timeout/size limits; retaining %d URL(s).", len(urls))
        toolstatus.record("gau", "timeout" if timed_out else "truncated", f"kept {len(urls)} URL(s)")
    elif process.returncode not in (0, None):
        logger.warning("[-] gau exited with code %s; retaining %d URL(s).", process.returncode, len(urls))
        toolstatus.record("gau", "failed", f"exit {process.returncode}, kept {len(urls)} URL(s)")
    else:
        toolstatus.record("gau", "ok")
    logger.info("[+] gau collected %d archived URL(s).", len(urls))
    return sorted(urls)


async def run_httpx(domains: List[str], rate_limit: Optional[int] = None,
                    timeout: int = 300) -> List[dict]:
    """
    Probe hosts with httpx (-td technology detection, -server header; CDN
    detection is on by default). Returns one record per live web server:

        {"url": "https://a.example.com", "input": "a.example.com", "status_code": 200,
         "ip": "93.184.216.34", "webserver": "nginx/1.18.0", "tech": ["Nginx:1.18.0", "PHP"],
         "cdn": False, "cdn_name": None}

    status_code is None when httpx did not report an integer.
    """
    if not domains:
        return []

    logger.info("[*] Running httpx on %d host(s) (rate limit: %s req/s)...",
                len(domains), rate_limit or "tool default")
    input_data = "\n".join(domains).encode()
    live: List[dict] = []

    try:
        process = await asyncio.create_subprocess_exec(
            "httpx", "-silent", "-json", "-td", "-server", "-timeout", "20", "-retries", "2", *_rate_args(rate_limit),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env(), **_SPAWN_EXTRA,
        )
        stdout, stderr, timed_out = await _communicate_with_partial(
            process, input_data, limits.cap_timeout(timeout))
        _record_exec("httpx", process, stdout, stderr, timed_out)
        if timed_out:
            logger.warning("[-] httpx timed out after %ss - parsing %d partial output byte(s).",
                           timeout, len(stdout))
            if stderr:
                logger.debug("[-] httpx stderr before timeout: %s",
                             stderr.decode(errors="replace").strip()[:500])

        for line in stdout.decode(errors="replace").splitlines():
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if not isinstance(data, dict) or not data.get("url") or data.get("failed"):
                continue
            status = data.get("status_code")
            addresses = data.get("a") if isinstance(data.get("a"), list) else []
            live.append({
                "url": data["url"],
                "input": str(data.get("input") or "").strip().lower() or None,
                "status_code": status if isinstance(status, int) else None,
                "ip": data.get("host_ip") or (addresses[0] if addresses else None),
                "webserver": data.get("webserver") or None,
                "tech": [str(t) for t in data.get("tech") or []],
                "cdn": bool(data.get("cdn")),
                "cdn_name": data.get("cdn_name") or None,
            })

        logger.info("[+] httpx found %d live web servers.", len(live))
    except FileNotFoundError:
        logger.info("[-] httpx is not installed - web probing skipped.")
        toolstatus.record("httpx", "missing")
    except Exception as e:
        logger.error("[-] httpx failed: %s", e)
        toolstatus.record("httpx", "failed", type(e).__name__)

    return live


WHATWEB_AGGRESSION = "1"          # 1 = stealthy: one request per target. 3+ makes extra requests per plugin.
WHATWEB_MAX_THREADS = 40          # upper bound for one whatweb process (see _whatweb_threads)
WHATWEB_CHUNK = 120               # targets per whatweb process (they are passed as arguments)


def _whatweb_threads(rate_limit: Optional[int] = None, threads: Optional[int] = None) -> int:
    """
    Threads for ONE whatweb process.

    An explicit setting (config.toml `whatweb_threads`, or the `threads` argument) wins.
    Otherwise: one thread per requested req/s, capped at WHATWEB_MAX_THREADS. WhatWeb has no
    requests-per-second flag, so the thread count is the only handle on its speed. The old
    formula divided the rate by 5 and capped at 10, which pinned every scan at 10 threads.
    """
    if threads and int(threads) > 0:
        return max(1, int(threads))
    return max(1, min(WHATWEB_MAX_THREADS, int(rate_limit or 10)))


def parse_whatweb_output(text: str) -> List[dict]:
    """
    whatweb --log-json prints a JSON array (some builds print one object per line, separated by commas).
    Returns [{"url", "status_code", "ip", "plugins"}]; entries without a target or plugins are dropped.
    """
    text = (text or "").strip()
    objects: list = []
    try:
        data = json.loads(text)
        objects = data if isinstance(data, list) else [data]
    except ValueError:
        for line in text.splitlines():
            line = line.strip().lstrip("[").rstrip(",]").strip()
            if not line.startswith("{"):
                continue
            try:
                objects.append(json.loads(line))
            except ValueError:
                continue
    out: List[dict] = []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        url = str(obj.get("target") or "").strip()
        plugins = obj.get("plugins")
        if not url or not isinstance(plugins, dict):
            continue
        status = obj.get("http_status")
        ip_values = (plugins.get("IP") or {}).get("string") if isinstance(plugins.get("IP"), dict) else None
        out.append({
            "url": url,
            "status_code": status if isinstance(status, int) else None,
            "ip": str(ip_values[0]) if isinstance(ip_values, list) and ip_values else None,
            "plugins": plugins,
        })
    return out


async def run_whatweb(urls: List[str], rate_limit: Optional[int] = None,
                      timeout: int = 300, threads: Optional[int] = None,
                      chunk_size: Optional[int] = None) -> List[dict]:
    """
    Fingerprint live web servers with WhatWeb. Sends traffic to the target: active mode only.

    Returns [{"url", "status_code", "ip", "plugins"}], one per answered URL (see parse_whatweb_output).
    WhatWeb has no requests-per-second option; --max-threads comes from `threads` when set,
    otherwise from the rate limit (one thread per req/s, at most WHATWEB_MAX_THREADS). The URLs
    go to whatweb `chunk_size` at a time, and every finished chunk logs how far the run is and
    roughly how long is left, so a large target does not look like a hang.
    """
    import shutil

    targets = [u for u in dict.fromkeys(urls or []) if str(u).lower().startswith(("http://", "https://"))]
    if not targets:
        return []
    if shutil.which("whatweb") is None:
        logger.info("[-] whatweb is not installed - technology detection with whatweb skipped.")
        toolstatus.record("whatweb", "missing")
        return []

    threads = _whatweb_threads(rate_limit, threads)
    size = max(1, int(chunk_size or WHATWEB_CHUNK))
    n_chunks = (len(targets) + size - 1) // size
    logger.info("[*] Running whatweb on %d live URL(s) (%d thread(s), %d per chunk, %d chunk(s))...",
                len(targets), threads, size, n_chunks)
    results: List[dict] = []
    started = time.monotonic()
    for index, i in enumerate(range(0, len(targets), size), start=1):
        chunk = targets[i:i + size]
        try:
            process = await asyncio.create_subprocess_exec(
                "whatweb", "-q", "--no-errors", "--color=never", "-a", WHATWEB_AGGRESSION,
                "--max-threads", str(threads), "--log-json=-", *chunk,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=child_env(), **_SPAWN_EXTRA,
            )
            stdout, stderr, timed_out = await _communicate_with_partial(
                process, b"", limits.cap_timeout(timeout))
            _record_exec("whatweb", process, stdout, stderr, timed_out)
            if timed_out:
                logger.warning("[-] whatweb timed out after %ss - parsing %d partial output byte(s).",
                               timeout, len(stdout))
            results += parse_whatweb_output(stdout.decode(errors="replace"))
        except FileNotFoundError:
            logger.info("[-] whatweb is not installed - technology detection with whatweb skipped.")
            toolstatus.record("whatweb", "missing")
            return results
        except Exception as e:
            logger.error("[-] whatweb failed: %s", e)
            toolstatus.record("whatweb", "failed", type(e).__name__)

        # Progress after every chunk: without it a slow target is indistinguishable from a hang.
        done = min(i + size, len(targets))
        elapsed = time.monotonic() - started
        eta = (elapsed / done) * (len(targets) - done) if done else 0.0
        logger.info("[*] whatweb: %d/%d URL(s) done (chunk %d/%d, %.0fs elapsed, ~%.0fs left, %d answered)",
                    done, len(targets), index, n_chunks, elapsed, eta, len(results))

    logger.info("[+] whatweb fingerprinted %d URL(s) in %.0fs.", len(results), time.monotonic() - started)
    return results


async def run_katana(urls: List[str], rate_limit: Optional[int] = None,
                     timeout: int = 300) -> List[str]:
    """Crawl live URLs with katana (JS parsing on, depth 2). Returns unique URLs found."""
    if not urls:
        return []

    logger.info("[*] Running katana on %d live URL(s) (rate limit: %s req/s)...",
                len(urls), rate_limit or "tool default")
    input_data = "\n".join(urls).encode()
    endpoints: Set[str] = set()

    try:
        process = await asyncio.create_subprocess_exec(
            "katana", "-silent", "-jc", "-jsl", "-kf", "all", "-d", "2",
            "-ct", "25", "-c", "5",
            "-ef", "css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,mp4,webm,pdf",
            # Stay on each seed's OWN host. katana's default (-fs rdn) follows links to
            # ANY subdomain of the root domain, including hosts the scope file excludes
            # (!admin.example.com) - and the request is sent before we can filter.
            "-fs", "fqdn",
            *_rate_args(rate_limit),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env(), **_SPAWN_EXTRA,
        )
        stdout, stderr, timed_out = await _communicate_with_partial(
            process, input_data, limits.cap_timeout(timeout))
        _record_exec("katana", process, stdout, stderr, timed_out)
        if timed_out:
            logger.warning("[-] katana timed out after %ss - parsing %d partial output byte(s).",
                           timeout, len(stdout))
            if stderr:
                logger.debug("[-] katana stderr before timeout: %s",
                             stderr.decode(errors="replace").strip()[:500])

        for line in stdout.decode(errors="replace").splitlines():
            url = line.strip()
            if url:
                endpoints.add(url)

        logger.info("[+] Katana extracted %d unique endpoints/URLs.", len(endpoints))
    except FileNotFoundError:
        logger.info("[-] katana is not installed - crawling skipped.")
        toolstatus.record("katana", "missing")
    except Exception as e:
        logger.error("[-] Katana failed: %s", e)
        toolstatus.record("katana", "failed", type(e).__name__)

    return sorted(endpoints)
