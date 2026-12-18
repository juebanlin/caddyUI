"""Publish an already tested multi-platform index, without building new layers."""
import json
import re
import subprocess
import sys
from pathlib import Path

IMAGE = "docker.io/juebanlin/caddy-ui"
STABLE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
TOOLS = ["docker", "buildx", "imagetools"]


def inspect(tag, optional=False):
    result = subprocess.run(
        [*TOOLS, "inspect", f"{IMAGE}:{tag}"], capture_output=True, text=True
    )
    if result.returncode:
        if optional and re.search(r"not found|manifest unknown", result.stderr, re.I):
            return None
        sys.exit(result.stderr)
    match = re.search(r"^Digest:\s+(sha256:[a-f0-9]{64})$", result.stdout, re.M)
    if not match:
        sys.exit(f"Unable to read digest for {tag}")
    print(tag, match[1], flush=True)
    return match[1]


def promote(tag):
    if not STABLE.fullmatch(tag):
        sys.exit("Expected vMAJOR.MINOR.PATCH")
    version = tag[1:]
    notes = Path(f"releases/{version}.md").read_text(encoding="utf-8")
    spec = json.loads(Path(f"releases/{version}.json").read_text(encoding="utf-8"))
    source, digest = spec["source"], spec["digest"]
    if not re.fullmatch(re.escape(version) + r"-[A-Za-z0-9][A-Za-z0-9.-]*", source):
        sys.exit("Wrong candidate version")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest) or digest not in notes:
        sys.exit("Invalid or undocumented digest")
    if not re.fullmatch(r"[a-f0-9]{40}", spec["commit"]):
        sys.exit("Invalid candidate commit")
    subprocess.run(["git", "merge-base", "--is-ancestor", spec["commit"], "HEAD"], check=True)
    tags = subprocess.check_output(["git", "tag", "--list", "v*"], text=True).splitlines()
    stable = [t for t in tags if STABLE.fullmatch(t)]
    if tag != max(stable, key=lambda t: tuple(map(int, t[1:].split(".")))):
        sys.exit("Refusing to move latest back to an older release")
    if inspect(source) != digest:
        sys.exit("Candidate digest changed")
    if inspect(version, optional=True) not in (None, digest):
        sys.exit("Refusing to replace an existing release")
    ref = f"{IMAGE}@{digest}"
    index = json.loads(subprocess.check_output([*TOOLS, "inspect", "--raw", ref]))
    platforms = {m["platform"]["architecture"] for m in index["manifests"]
                 if m.get("platform", {}).get("os") == "linux"}
    if not {"amd64", "arm64"} <= platforms:
        sys.exit("Missing required Linux architectures")
    for target in (version, "latest"):
        subprocess.run([*TOOLS, "create", "--tag", f"{IMAGE}:{target}", ref], check=True)
        if inspect(target) != digest:
            sys.exit(f"Unexpected digest for {target}")
    if inspect(source) != digest:
        sys.exit("Candidate changed during release")


if __name__ == "__main__":
    promote(sys.argv[1])
