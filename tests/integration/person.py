"""Inside the image: run `bw` as one made-up person, over the same front the real run uses.

Commands come on stdin as a JSON list of argument lists; `{"json": …}` as an argument is
passed base64 encoded, as `bw create` and `bw edit` take it. Prints the outputs as JSON.
"""

import base64
import json
import os
import sys
import tempfile
from importlib.machinery import SourceFileLoader
from pathlib import Path

run = SourceFileLoader("run", "/usr/local/bin/opstend-vault-read").load_module()

with tempfile.TemporaryDirectory() as folder, run.Front(run.SERVER, Path(folder), 8443) as front:
    env = dict(os.environ, NODE_EXTRA_CA_CERTS=str(front.certificate), BW_NOINTERACTION="true")
    client = run.Client(env)
    if not client.signed_in():
        client.run("config", "server", "https://localhost:8443")
        client.run("login", env["WHO"], "--passwordenv", "BW_PASSWORD")
    env["BW_SESSION"] = client.run("unlock", "--passwordenv", "BW_PASSWORD", "--raw")
    client.run("sync")
    out = []
    for command in json.load(sys.stdin):
        args = [
            base64.b64encode(json.dumps(a["json"]).encode()).decode() if isinstance(a, dict) else a
            for a in command
        ]
        out.append(client.run(*args))
    print(json.dumps(out))
