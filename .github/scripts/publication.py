"""Offline publication check. Run from a checkout, or pass files/directories explicitly."""

import argparse
import ipaddress
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# Keep real deployment identifiers outside the checkout. Never log matched text.
PUBLIC = set(
    [
        "brand",
        "client-go",
        "client-py",
        "client-rs",
        "deadhop-payments-startos",
        "deadhop-lnaddr-startos",
        "deadhop-relay-startos",
        "js",
        "lnaddr",
        "qc",
        "relay",
        "server",
        "site",
        "stack",
        "umbrel",
        "wallet",
        ".github",
    ]
)
REPOSITORY = re.compile(
    r"(?:github\.com[/:]|githubusercontent\.com/)deadhop/([\w.-]+)"
    r"|(?<![@\w/.-])deadhop/([\w-]+)(?=[#\s),`]|$)",
    re.I,
)
LOCAL = re.compile(
    r"(?i)(?:/Users[/][^/\s]+/|/private[/]tmp/|\.lab\.[a-z]"
    r"|\.ts\.net\b|\bhome[l]ab\b|[a-z0-9-]+\.home\.arpa\b)"
)
LAN = re.compile(
    r"(?<![\w.])(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01])"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d+\.\d+(?![\w.]|/\d)"
)
CREDENTIAL = re.compile(
    r"\b(?:nsec1[02-9ac-hj-np-z]{50,}|[xt]prv\w{80,}|github_pat_\w{40,}"
    r"|gh[pousr]_\w{32,})|-----BEGIN (?:\w+ )?PRIVATE KEY-----"
)
IMAGES = {".png", ".webp", ".jpeg", ".jpg", ".gif", ".tif", ".tiff", ".bmp"}
VISION = """
import Vision
for path in CommandLine.arguments.dropFirst() {
    try autoreleasepool {
        let request = VNRecognizeTextRequest()
        request.usesLanguageCorrection = false
        try VNImageRequestHandler(url: URL(fileURLWithPath: path), options: [:]).perform([request])
        for item in request.results ?? [] {
            print(item.topCandidates(1).first?.string ?? "")
        }
        print("\\u{0}", terminator: "")
    }
}
"""


def ocr(images):
    if not images:
        return
    if sys.platform == "darwin" and shutil.which("swift"):
        result = subprocess.run(["swift", "-", *images], input=VISION, text=True, capture_output=True)
        blocks = result.stdout.split("\0")
        if result.returncode or len(blocks) != len(images) + 1:
            sys.exit("Image inspection failed. Review the images before publishing.")
        for index, path in enumerate(images):
            yield path, blocks[index]
    else:
        if not shutil.which("tesseract"):
            sys.exit("Install tesseract-ocr to check screenshots.")
        for path in images:
            result = subprocess.run(["tesseract", str(path.resolve()), "stdout"], text=True, capture_output=True)
            if result.returncode:
                sys.exit("Could not inspect image: " + str(path))
            yield path, result.stdout


def has_private_ipv6(text):
    text = re.sub(r"(?i)\bfd00::/8\b", "", text)  # Documented overlay network.
    for candidate in re.findall(r"(?i)\b(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]+", text):
        try:
            address = ipaddress.IPv6Address(candidate)
        except ValueError:
            continue
        # Tor uses this prefix for PROXY circuit identifiers.
        if not str(address).startswith("fc00:dead:beef:4dad:"):
            return True
    return False


def problems(text, private, example=False):
    if any(v in text.casefold() for v in private):
        yield "local value"
    for match in REPOSITORY.finditer(text):
        name = (match[1] or match[2]).rstrip(".").removesuffix(".git")
        if name.lower() not in PUBLIC:
            yield "unlisted project repository"
            break
    if LOCAL.search(text.replace(".home.arpa", "") if example else text):
        yield "machine-specific path or name"
    if not example:
        if LAN.search(text) or has_private_ipv6(text):
            yield "private address"
        if CREDENTIAL.search(text):
            yield "credential"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdin", action="store_true", help="check prepared text from standard input")
    parser.add_argument("--event", type=Path, help="GitHub event payload")
    parser.add_argument("--private-file", type=Path, help="trusted local KEY=value file or one value per line")
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()
    private = set()
    if args.private_file:
        for line in args.private_file.read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                value = line.split("=", 1)[-1].strip().strip("\\\"'")
                private.update(v.strip().casefold() for v in value.split(",") if len(v.strip()) >= 6)
    errors = set()
    private.update(v.strip().casefold() for v in os.environ.get("CHECK_PRIVATE", "").split(",") if v.strip())

    def check(label, text, example=False):
        for why in problems(text, private, example):
            errors.add(f"{label}: {why}")

    if args.stdin:
        check("prepared text", sys.stdin.read())
    if args.event:
        import json

        event = json.loads(args.event.read_text())
        entries = [event.get(k) or {} for k in ("release", "pull_request", "comment", "issue")]
        for item in entries + event.get("commits", []):
            for key in ("title", "name", "body", "message"):
                check("event " + key, item.get(key) or "")
    files = []
    for path in args.paths:
        if path.is_dir():
            files.extend(p for p in path.rglob("*") if p.is_file())
        else:
            files.append(path)
    if not args.paths and not args.stdin:
        files = [Path(p) for p in subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0") if p]
    images = []
    for path in files:
        check("file name", path.name)
        if path.is_symlink():
            check("symlink", os.readlink(path))
            continue
        if not path.is_file():
            sys.exit("Missing input: " + str(path))
        if (path.name == ".env" or path.name.startswith(".env.")) and path.name != ".env.example":
            errors.add("Environment file included in publication")
        data = path.read_bytes()
        if path.suffix.lower() in IMAGES:
            images.append(path)
        # Test-only fixtures intentionally use example addresses and keys.
        example = (
            "tests" in path.parts
            or "testdata" in path.parts
            or "fixtures" in path.parts
            or path.name == "test-config.sh"
            or ".test." in path.name
            or path.name.endswith("_test.go")
        )
        text = data.decode("utf-8", "ignore")
        if path.suffix.lower() in IMAGES:
            # Raw metadata can contain author paths. Image bytes are not prose.
            text = "\n".join(re.findall(r"[ -~]{6,}", text))
        if path.suffix == ".rs":
            example = example or path.name.endswith("tests.rs") or "bench" in path.parts
            parts = re.split(r"#\[cfg\(test\)\]\s+(?:pub(?:\(crate\))? )?mod tests \{", text, maxsplit=1)
            text = parts[0]
            if len(parts) == 2:
                check(str(path), parts[1], True)
        check(str(path), text, example)
    for path, text in ocr(images):
        check(str(path), text)
    if errors:
        sys.exit("\n".join(sorted(errors)))
    print(f"Publication check passed for {len(files)} files and {len(images)} images.")


if __name__ == "__main__":
    main()
