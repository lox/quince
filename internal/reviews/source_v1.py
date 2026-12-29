"""Fetch one frozen Quince comparison in a projectless reviewer orb."""

import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

PACK_LIMIT = 128 * 1024 * 1024


def fail(stage, status=-1):
    print(json.dumps({"sourceError": status, "stage": stage}))
    sys.exit(0)


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        fail(stage)
    return seconds


def timed_out(*_):
    raise TimeoutError


def download(url, deadline):
    global stage
    endpoint = urlsplit(url)
    for attempt in range(4):
        if attempt:
            if remaining(deadline) <= 10:
                fail("download")
            time.sleep(10)
        # Each attempt needs a fresh thread identity. Keep it out of argv and logs.
        stage = "token"
        try:
            token = subprocess.check_output(
                ["amp", "orb", "id-token", "--audience", url.rsplit("/", 1)[0], "--ttl-seconds", "60"],
                stderr=subprocess.DEVNULL, timeout=min(30, remaining(deadline)), text=True,
            ).strip()
            if not token:
                fail("token")
        except (OSError, subprocess.SubprocessError):
            fail("token")

        # HTTPConnection never follows redirects or forwards the bearer token.
        stage = "download"
        # Bound the entire transfer, not just individual socket reads.
        timeout = min(130, remaining(deadline))
        conn = http.client.HTTPSConnection(endpoint.netloc, timeout=timeout)
        try:
            signal.setitimer(signal.ITIMER_REAL, timeout)
            conn.request("GET", endpoint.path, headers={
                "Authorization": "Bearer " + token,
                "User-Agent": "Quince-Reviewer/1.0 (+https://quince.sh)",
            })
            response = conn.getresponse()
            if response.status != 200:
                if attempt < 3 and (response.status == 403 or response.status >= 500):
                    continue
                fail("download", response.status)
            close_delimited = response.length is None and not response.chunked
            data = response.read(PACK_LIMIT + 1)
            if len(data) > PACK_LIMIT:
                fail("download", 413)
            if response.length:
                raise http.client.IncompleteRead(data)
            digest = response.getheader("X-Quince-SHA256")
            if hashlib.sha256(data).hexdigest() != digest:
                # Without framing, a broken connection looks like a clean EOF.
                if close_delimited and digest and attempt < 3:
                    continue
                fail("checksum")
            return data
        except (OSError, http.client.HTTPException):
            if attempt == 3:
                fail("download")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            conn.close()


stage = "download"
signal.signal(signal.SIGALRM, timed_out)
try:
    url, base, head, setup_end = sys.argv[1:]
    # Reserve 30 seconds for reporting and a minute for Git. Even after an
    # 80s bootstrap, the normal budget covers 4*(30+130) + 3*10 = 670s.
    deadline = time.monotonic() + (int(setup_end) - time.time()) - 30
    pack = download(url, deadline - 60)
    stage = "init"
    signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
    repo = Path(tempfile.mkdtemp(prefix="quince-", dir=Path.cwd()))
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}

    def git(*args, data=b""):
        return subprocess.check_output(["git", *args], cwd=repo, env=env, input=data, stderr=subprocess.DEVNULL)

    git("init", "-q", "--template=")
    git("config", "core.hooksPath", os.devnull)
    (repo / ".git/shallow").write_text(base + "\n" + head + "\n")
    stage = "index-pack"
    git("index-pack", "--stdin", data=pack)
    stage = "checkout"
    git("checkout", "--detach", head)
    stage = "verify"
    if git("rev-parse", "HEAD").strip() != head.encode():
        fail(stage)
    git("cat-file", "-e", base + "^{commit}")
    signal.alarm(0)
    print(repo)
except (OSError, ValueError, subprocess.SubprocessError):
    fail(stage)
