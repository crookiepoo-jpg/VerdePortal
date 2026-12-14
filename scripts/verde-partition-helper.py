#!/usr/bin/env python3
"""Verde logical server partition helper — runs ON verde in Termux.

No root, no disk repartition, no wipe. Creates an isolated server-side
layout under ~/oldphone-node/server/, separate credential files (600),
storage quota + log rotation, and a secrets-free server backup.
Standard-phone data outside ~/oldphone-node is never touched here.
"""
import hashlib, json, os, pathlib, shutil, sys, tarfile, time

HOME = pathlib.Path.home()
BASE = HOME / "oldphone-node"
SERVER = BASE / "server"
DIRS = ["state", "logs", "snapshots", "events", "backups", "tmp"]
PART_FILE = BASE / "partition.json"
ENV_FILE = BASE / "partition.env"
META_IN = HOME / "storage" / "downloads" / ".verde-partition-meta.json"
QUOTA_MB = int(os.environ.get("VERDE_PARTITION_QUOTA_MB", "512"))
LOG_MAX = int(os.environ.get("VERDE_PARTITION_LOG_MAX_BYTES", str(5 * 1024 * 1024)))


def load_json(p, default):
    try:
        v = json.loads(p.read_text())
        return v if isinstance(v, dict) else default
    except Exception:
        return default


def save_json(p, v):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(p) + ".tmp"
    pathlib.Path(tmp).write_text(json.dumps(v, indent=1))
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def dir_bytes(p):
    total = 0
    try:
        for root, _dirs, files in os.walk(p):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
    except OSError:
        pass
    return total


def rotate_logs():
    rotated = []
    for name in ("events.log", "node.log", "security_events.jsonl"):
        p = BASE / name
        try:
            if p.exists() and p.stat().st_size > LOG_MAX:
                old = BASE / (name + ".1")
                try:
                    old.unlink()
                except OSError:
                    pass
                os.replace(p, old)
                p.touch()
                rotated.append(name)
        except OSError:
            pass
    return rotated


def prune_quota():
    """Prune only disposable partition data: old backups/snapshots/tmp.
    State + credentials are never pruned."""
    pruned = []
    quota = QUOTA_MB * 1024 * 1024
    for sub in ("tmp", "snapshots", "backups"):
        d = SERVER / sub
        if not d.exists():
            continue
        files = sorted((f for f in d.iterdir() if f.is_file()),
                       key=lambda f: f.stat().st_mtime if f.exists() else 0)
        for f in files:
            if dir_bytes(SERVER) <= quota:
                break
            try:
                f.unlink()
                pruned.append(str(f.relative_to(BASE)))
            except OSError:
                pass
    return pruned


def ensure_layout():
    BASE.mkdir(parents=True, exist_ok=True)
    for d in DIRS:
        p = SERVER / d
        p.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass
    try:
        os.chmod(SERVER, 0o700)
    except OSError:
        pass
    # Separate credential domain: server secrets live only in these files,
    # 600, never in shared storage, never in the backup tarball.
    for p in (HOME / ".node.env", BASE / "paired.json", BASE / "security.json",
              BASE / "server_id.txt", PART_FILE):
        try:
            if p.exists():
                os.chmod(p, 0o600)
        except OSError:
            pass
    ENV_FILE.write_text(
        "# Verde server partition resource limits (sourced by start-node.sh)\n"
        "VERDE_PARTITION=logical\n"
        "VERDE_PARTITION_QUOTA_MB=%d\n" % QUOTA_MB +
        "VERDE_PARTITION_LOG_MAX_BYTES=%d\n" % LOG_MAX +
        "NODE_PORT=8788\n")
    try:
        os.chmod(ENV_FILE, 0o600)
    except OSError:
        pass
    readme = SERVER / "README-PARTITION.txt"
    readme.write_text(
        "VERDE SERVER PARTITION (logical, no-root)\n"
        "Server side: ~/oldphone-node/server/{state,logs,snapshots,events,backups,tmp}\n"
        "Node state/credentials stay in ~/oldphone-node/*.json + ~/.node.env (600).\n"
        "Standard-phone apps/data live outside this tree and are untouched by the node.\n"
        "True disk repartition/root is deliberately NOT done: wipe/brick risk.\n")


def summary(meta):
    dirs = {}
    for d in DIRS:
        p = SERVER / d
        dirs[d] = {"exists": p.exists(), "bytes": dir_bytes(p)}
    used = dir_bytes(SERVER)
    return {
        "enabled": bool(meta.get("enabled")),
        "type": "logical-app-sandbox",
        "root_required": False,
        "disk_repartition": False,
        "server_root": "~/oldphone-node/server",
        "dirs": dirs,
        "quota_mb": QUOTA_MB,
        "used_mb": round(used / 1048576, 2),
        "quota_pct": round(100.0 * used / max(1, QUOTA_MB * 1048576), 1),
        "ports": {"node": 8788, "verdecam": "127.0.0.1:8081 only", "adb": 5555},
        "credentials": "separate files, 600, excluded from backup",
        "standard_side": meta.get("standard_side", {}),
        "work_profile": meta.get("work_profile", {}),
        "applied_at": meta.get("applied_at"),
        "version": meta.get("version"),
    }


def do_apply():
    ensure_layout()
    meta = load_json(PART_FILE, {})
    incoming = load_json(META_IN, {})
    meta.update(incoming)
    meta["enabled"] = True
    meta["type"] = "logical-app-sandbox"
    meta["applied_at"] = int(time.time())
    save_json(PART_FILE, meta)
    rotated = rotate_logs()
    pruned = prune_quota()
    try:
        META_IN.unlink()
    except OSError:
        pass
    out = summary(meta)
    out["rotated_logs"] = rotated
    out["pruned"] = pruned
    print(json.dumps(out))


def do_verify():
    meta = load_json(PART_FILE, {})
    out = summary(meta)
    out["layout_ok"] = all((SERVER / d).exists() for d in DIRS)
    print(json.dumps(out))
    return 0 if out["enabled"] and out["layout_ok"] else 1


def do_backup():
    ensure_layout()
    ts = time.strftime("%Y%m%d-%H%M%S")
    name = "verde-server-partition-backup-%s.tar.gz" % ts
    dest = HOME / "storage" / "downloads" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    exclude_names = {".node.env", ".verde-new-token.tmp", "pending_pair.json"}
    with tarfile.open(dest, "w:gz") as tar:
        for item in sorted(BASE.iterdir()):
            if item.name in exclude_names or item.name.endswith(".tmp"):
                continue
            if item.name == "server":
                for sub in sorted(item.iterdir()):
                    if sub.name in ("tmp",):
                        continue
                    tar.add(sub, arcname="oldphone-node/server/" + sub.name)
            else:
                tar.add(item, arcname="oldphone-node/" + item.name)
    sha = hashlib.sha256(dest.read_bytes()).hexdigest()
    # Keep a copy inside the partition backups dir too (quota-pruned).
    try:
        shutil.copy2(dest, SERVER / "backups" / name)
        prune_quota()
    except OSError:
        pass
    print(json.dumps({"backup": name, "bytes": dest.stat().st_size, "sha256": sha,
                      "secrets_excluded": sorted(exclude_names)}))


def do_rollback():
    meta = load_json(PART_FILE, {})
    meta["enabled"] = False
    meta["rolled_back_at"] = int(time.time())
    save_json(PART_FILE, meta)
    print(json.dumps({"enabled": False,
                      "note": "partition data kept; standard side restored by Samsung script"}))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if mode == "apply":
        do_apply()
    elif mode == "backup":
        do_backup()
    elif mode == "rollback":
        do_rollback()
    elif mode == "verify":
        raise SystemExit(do_verify())
    else:
        print("usage: verde-partition-helper.py apply|verify|backup|rollback")
        raise SystemExit(2)
