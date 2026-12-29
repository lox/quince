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


def download(url):
    global stage
    endpoint = urlsplit(url)
    for attempt in range(4):
        if attempt:
            time.sleep(10)
        # Each attempt needs a fresh thread identity. Keep it out of argv and logs.
        stage = "token"
        try:
            token = subprocess.check_output(
                ["amp", "orb", "id-token", "--audience", url.rsplit("/", 1)[0], "--ttl-seconds", "60"],
                stderr=subprocess.DEVNULL, timeout=30, text=True,
            ).strip()
            if not token:
                fail("token")
        except (OSError, subprocess.SubprocessError):
            fail("token")

        # HTTPConnection never follows redirects or forwards the bearer token.
        stage = "download"
        conn = http.client.HTTPSConnection(endpoint.netloc, timeout=130)
        try:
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
            conn.close()


stage = "download"
# Leave two minutes of the launch budget for curl, digest verification and reporting.
signal.signal(signal.SIGALRM, lambda *_: fail(stage))
signal.alarm(600)
try:
    url, base, head = sys.argv[1:]
    pack = download(url)
    stage = "init"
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
