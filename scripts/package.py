#!/usr/bin/env python3
"""Build and package Goboguard for a separate Linux installation host."""
import sys
sys.dont_write_bytecode = True
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
LOCAL_ONLY = frozenset(("AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "GEMINI.md",
                        ".agents", ".codex", ".claude", ".gemini", "superpowers"))


def protected_path(name):
    return bool(LOCAL_ONLY.intersection(PurePosixPath(name).parts))


def output_directory(raw):
    supplied = Path(raw)
    for part in (supplied, *supplied.parents):
        if part.is_symlink():
            raise ValueError("output directory must not traverse symlinks")
    path = Path(os.path.abspath(os.path.normpath(raw)))
    for part in (*reversed(path.parents), path):
        if part.is_symlink():
            raise ValueError("output directory must not traverse symlinks")
        try:
            part.mkdir(mode=0o750)
        except FileExistsError:
            if not part.is_dir():
                raise ValueError("output component is not a directory")
        else:
            part.chmod(0o750)
    return path


def publish(source, target):
    """Publish without overwriting existing files, directories or symlinks."""
    fd, temporary = tempfile.mkstemp(prefix="." + target.name + ".", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as out, source.open("rb") as incoming:
            shutil.copyfileobj(incoming, out)
            out.flush()
            os.fsync(out.fileno())
            os.fchmod(out.fileno(), 0o644)
            info = os.fstat(out.fileno())
        os.link(temporary, target)
        return info
    finally:
        os.unlink(temporary)


def verify_archive(path):
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        if not members:
            raise ValueError("empty distribution")
        for member in members:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts or name.parts[0] != "goboguard" or protected_path(member.name) or not (member.isfile() or member.isdir()):
                raise ValueError("invalid archive member")
    return True


def archive_tree(root, target):
    with tarfile.open(target, "x:gz") as archive:
        archive.add(root, arcname="goboguard")
    verify_archive(target)


def checksum(path):
    with path.open("rb") as incoming:
        digest = hashlib.file_digest(incoming, "sha256").hexdigest()
    sidecar = path.with_name(path.name + ".sha256")
    with sidecar.open("x") as out:
        out.write(digest + "  " + path.name + "\n")
    return sidecar


def archive_name(version, arch, mode):
    return f"goboguard_{version}_linux_{arch}_{mode}.tar.gz"


def build_settings(arch, mode):
    env = dict(os.environ, GOCACHE="/build/cache", GOMODCACHE="/build/mod", GOTMPDIR="/build/tmp", TMPDIR="/build/tmp", GOTOOLCHAIN="go1.26.11", GOOS="linux", GOARCH=arch, CGO_ENABLED="0")
    if mode == "classic":
        return ["-tags="], env
    if mode != "hybrid":
        raise ValueError("unknown key exchange")
    return ["-tags=goboguard_mlkem"], env


def verify_executable(path, arch):
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != {"amd64": 62, "arm64": 183}[arch]:
        raise ValueError("unexpected binary format or architecture")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    if size < 56 or offset + size * count > len(data):
        raise ValueError("invalid ELF program headers")
    for i in range(count):
        if struct.unpack_from("<I", data, offset + i * size)[0] in (2, 3):
            raise ValueError("distribution binary must be static (no dynamic loader/dependencies)")


def build_information(arch, mode, flags, env):
    info = {"architecture": arch, "key_exchange": mode, "go": subprocess.check_output(["go", "version"], env=env, text=True).strip(), "build_flags": flags, "cgo": env["CGO_ENABLED"]}
    if mode == "hybrid":
        info["mlkem_provider"] = "crypto/mlkem"
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    parser.add_argument("--key-exchange", choices=("classic", "hybrid"), default="classic")
    parser.add_argument("--output-dir", default=str(ROOT / "dist"))
    args = parser.parse_args()
    os.umask(0o027)
    if not os.path.ismount("/build") or not os.access("/build", os.W_OK) or shutil.disk_usage("/build").free < 1024**3:
        parser.error("/build must be mounted, writable and have at least 1 GiB free")
    output = output_directory(args.output_dir)
    version = re.search(r"const Version = \"([0-9.]+)\"", (ROOT / "version.go").read_text()).group(1)
    name = archive_name(version, args.arch, args.key_exchange)
    destination = output / name
    if os.path.lexists(destination) or os.path.lexists(str(destination) + ".sha256"):
        raise FileExistsError("distribution or checksum already exists")
    staging = output_directory("/build/goboguard/package")
    with tempfile.TemporaryDirectory(prefix="linux-", dir=staging) as work:
        work = Path(work)
        work.chmod(0o750)
        tree = work / "goboguard"
        for part in ("bin", "libexec", "config", "docs", "systemd", "licenses"):
            (tree / part).mkdir(parents=True, mode=0o750)
        flags, env = build_settings(args.arch, args.key_exchange)
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", *flags, "-o", str(tree / "bin/goboguard"), "."], cwd=ROOT, env=env, check=True)
        verify_executable(tree / "bin/goboguard", args.arch)
        shutil.copy2(ROOT / "scripts/goboguard-config", tree / "bin/goboguard-config")
        (tree / "build-info.json").write_text(json.dumps(build_information(args.arch, args.key_exchange, flags, env), indent=2) + "\n")
        shutil.copy2(ROOT / "scripts/goboguard-quick", tree / "libexec/goboguard-quick")
        shutil.copy2(ROOT / "systemd/goboguard@.service", tree / "systemd")
        for path in (ROOT / "config").glob("*.example"):
            shutil.copy2(path, tree / "config")
            (tree / "config" / path.name).chmod(0o640)
        for path in (ROOT / "docs").glob("*.md"):
            if not protected_path(path.name):
                shutil.copy2(path, tree / "docs")
        for path in (ROOT / "docs/images").glob("*.png"):
            (tree / "docs/images").mkdir(mode=0o750, exist_ok=True)
            shutil.copy2(path, tree / "docs/images")
        shutil.copy2(ROOT / "README.md", tree)
        shutil.copy2(ROOT / "LICENSE", tree / "licenses/MIT.txt")
        for path in (ROOT / "LICENSES").glob("*.txt"):
            shutil.copy2(path, tree / "licenses")
        archive = work / name
        archive_tree(tree, archive)
        sidecar = checksum(archive)
        owned = []
        try:
            for source in (archive, sidecar):
                target = output / source.name
                info = publish(source, target)
                owned.append((target, info))
        except BaseException:
            for path, info in owned:
                if path.exists() and os.path.samestat(info, path.lstat()):
                    path.unlink()
            raise
    print(destination)


if __name__ == "__main__":
    main()
