#!/usr/bin/env python3
"""Pull a public GHCR image's linux/amd64 layers into a directory, no docker.

usage: fetch_image.py OWNER/NAME TAG DEST
Prints the tags the registry lists, the manifest digest and each layer.
"""
import json
import subprocess
import sys
import urllib.request

repo, tag, dest = sys.argv[1:4]
reg = "https://ghcr.io"


def get(url, accept=None, token=None):
    req = urllib.request.Request(url)
    if accept:
        req.add_header("Accept", accept)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    return urllib.request.urlopen(req, timeout=120)


tok = json.load(get(f"{reg}/token?scope=repository:{repo}:pull&service=ghcr.io"))["token"]
try:
    tags = json.load(get(f"{reg}/v2/{repo}/tags/list?n=1000", token=tok)).get("tags", [])
    print("fetch: tags", tags[-30:])
except Exception as e:  # noqa: BLE001
    print("fetch: tags list failed", e)
acc = ",".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
r = get(f"{reg}/v2/{repo}/manifests/{tag}", acc, tok)
print("fetch: manifest digest", r.headers.get("Docker-Content-Digest"))
m = json.load(r)
if "manifests" in m:
    pick = [x for x in m["manifests"]
            if x.get("platform", {}).get("architecture") == "amd64"
            and x.get("platform", {}).get("os") == "linux"][0]
    print("fetch: platform manifest", pick["digest"])
    m = json.load(get(f"{reg}/v2/{repo}/manifests/{pick['digest']}", acc, tok))
cfg = json.load(get(f"{reg}/v2/{repo}/blobs/{m['config']['digest']}", token=tok))
print("fetch: created", cfg.get("created"))
for h in cfg.get("history", [])[-12:]:
    print("fetch: history", h.get("created"), (h.get("created_by") or "")[:160])
subprocess.run(["mkdir", "-p", dest], check=True)
for layer in m["layers"]:
    print("fetch: layer", layer["digest"], layer["size"])
    blob = get(f"{reg}/v2/{repo}/blobs/{layer['digest']}", token=tok)
    p = subprocess.Popen(["tar", "-xz", "-C", dest, "--no-same-owner",
                          "--exclude=dev/*", "--warning=no-unknown-keyword"],
                         stdin=subprocess.PIPE)
    while True:
        chunk = blob.read(1 << 20)
        if not chunk:
            break
        p.stdin.write(chunk)
    p.stdin.close()
    print("fetch: tar rc", p.wait())
