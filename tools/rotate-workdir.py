#!/usr/bin/env python3
"""Archive one finished syz-manager workdir and start a fresh campaign."""

import argparse
import datetime
import json
import os
import pathlib
import stat
import sys


def running_managers():
    pids = []
    for entry in pathlib.Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            argv0 = (entry / "cmdline").read_bytes().split(b"\0", 1)[0]
        except (OSError, PermissionError):
            continue
        if pathlib.Path(os.fsdecode(argv0)).name == "syz-manager":
            pids.append(entry.name)
    return pids


def workdir_from_config(config_path):
    with config_path.open(encoding="utf-8") as config_file:
        config = json.load(config_file)
    raw = config.get("workdir")
    if not isinstance(raw, str) or not raw:
        raise ValueError("config has no workdir")
    path = pathlib.Path(raw).expanduser()
    if path.is_symlink():
        raise ValueError("workdir must not be a symlink")
    # Match syz-manager: relative workdirs are resolved from the process cwd.
    path = path.resolve()
    if path == pathlib.Path("/") or path == pathlib.Path.home().resolve():
        raise ValueError("refusing to rotate a system or home directory")
    repository = pathlib.Path(__file__).resolve().parent.parent
    if os.path.commonpath((str(repository), str(path))) == str(path):
        raise ValueError("refusing to rotate the repository or one of its parents")
    config = config_path.resolve()
    if os.path.commonpath((str(config), str(path))) == str(path):
        raise ValueError("config file must be outside the workdir")
    return path


def rotate(config_path):
    workdir = workdir_from_config(config_path)
    pids = running_managers()
    if pids:
        raise RuntimeError("syz-manager is still running (PID " + ", ".join(pids) + ")")
    if workdir.exists() and not workdir.is_dir():
        raise RuntimeError(f"workdir is not a directory: {workdir}")
    if not workdir.exists():
        workdir.mkdir(parents=True, mode=0o700)
        (workdir / ".gitkeep").touch()
        print(f"Fresh workdir created: {workdir}")
        return
    stale = sorted(path for path in workdir.glob("instance-*") if path.is_dir())
    if stale:
        raise RuntimeError(
            f"clone directories remain in {workdir}; start and stop the manager "
            "to let VMware cleanup finish before rotating"
        )

    mode = stat.S_IMODE(workdir.stat().st_mode)
    archive_root = workdir.with_name(workdir.name + "-runs")
    if archive_root.is_symlink():
        raise RuntimeError(f"archive path is a symlink: {archive_root}")
    archive_root.mkdir(mode=0o700, exist_ok=True)
    if not archive_root.is_dir():
        raise RuntimeError(f"archive path is not a directory: {archive_root}")
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    archive = archive_root / f"{timestamp}-{os.getpid()}"
    workdir.rename(archive)
    try:
        workdir.mkdir(mode=mode)
        (workdir / ".gitkeep").touch()
    except OSError:
        archive.rename(workdir)
        raise
    print(f"Previous campaign archived: {archive}")
    print(f"Fresh workdir ready: {workdir}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=pathlib.Path, help="syz-manager JSON config")
    args = parser.parse_args()
    try:
        rotate(args.config)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
