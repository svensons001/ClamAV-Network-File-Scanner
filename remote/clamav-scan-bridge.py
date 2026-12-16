#!/usr/bin/python3
"""Root SSH forced-command bridge: enumerate and stream regular files on the PVE OS filesystem only."""
import base64
import json
import os
import stat
import sys

ROOT_DEV = os.stat("/").st_dev
EXCLUDED = (
    "/proc", "/sys", "/dev", "/run", "/tmp", "/mnt", "/media",
    "/var/lib/lxc", "/var/lib/vz",
)

def excluded(path):
    return any(path == root or path.startswith(root + "/") for root in EXCLUDED)

def emit_manifest():
    for current, dirs, files in os.walk("/", topdown=True, followlinks=False):
        kept = []
        for name in dirs:
            path = os.path.join(current, name)
            try:
                if excluded(path) or os.path.islink(path) or os.path.ismount(path):
                    continue
                if os.stat(path, follow_symlinks=False).st_dev != ROOT_DEV:
                    continue
                kept.append(name)
            except OSError:
                continue
        dirs[:] = kept
        for name in files:
            path = os.path.join(current, name)
            try:
                info = os.lstat(path)
                if stat.S_ISREG(info.st_mode) and info.st_dev == ROOT_DEV and not excluded(path):
                    sys.stdout.write(json.dumps({"path": path, "size": info.st_size}, ensure_ascii=True) + "\n")
            except OSError:
                continue
    sys.stdout.flush()

def stream_file(encoded):
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
        path = os.fsdecode(raw)
        if not path.startswith("/") or "/../" in path or path.endswith("/..") or excluded(path):
            raise ValueError()
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_dev != ROOT_DEV:
            raise ValueError()
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        with os.fdopen(fd, "rb", buffering=0) as source:
            current = os.fstat(source.fileno())
            if not stat.S_ISREG(current.st_mode) or current.st_dev != ROOT_DEV:
                raise ValueError()
            while True:
                data = source.read(1024 * 1024)
                if not data:
                    break
                sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except Exception:
        sys.exit(2)

original = os.environ.get("SSH_ORIGINAL_COMMAND", "")
parts = original.split(" ")
if parts == ["list"]:
    emit_manifest()
elif len(parts) == 2 and parts[0] == "file":
    stream_file(parts[1])
else:
    sys.exit(64)
