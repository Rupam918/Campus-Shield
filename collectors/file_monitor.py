"""File activity monitor (watchdog) restricted to ONE designated test directory.

  pip install watchdog
  python file_monitor.py --consent --dir ./test_dir --user rahul.cse

Maps watchdog events -> create/modify=file_write, delete=file_delete, move out to a path containing 'usb' or
'removable'=file_copy_usb, opened/read (Linux inotify only)=file_read. Files in a sub-folder named 'restricted' are
reported as restricted_access. User attribution: the OS does not expose the acting user via watchdog, so the
configured demo user is used (documented limitation).
"""
import argparse, os, sys, time
from common import require_consent, load_config, Sender
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

DEFAULTS = {"api_url": "http://localhost:8000", "api_key": "collector-dev-key", "directory": "./test_dir", "user": "rahul.cse", "device": None}

class H(FileSystemEventHandler):
    def __init__(self, s, user, device, root):
        self.s, self.user, self.device, self.root = s, user, device, root
    def _emit(self, etype, path, **kw):
        if os.path.isdir(path) and etype != "file_delete": return
        rel = os.path.relpath(path, self.root).replace(os.sep, "/")
        if "restricted" in rel.lower().split("/")[:-1]: etype = "restricted_access" if etype in ("file_read", "file_write") else etype
        size = os.path.getsize(path) if os.path.exists(path) else 0
        self.s.add(etype, self.user, resource="/" + rel, device=self.device, bytes=size, action=etype.split("_")[-1], raw={"abs_path": path, **kw})
    def on_created(self, e): self._emit("file_write", e.src_path, op="create")
    def on_modified(self, e): self._emit("file_write", e.src_path, op="modify")
    def on_deleted(self, e): self._emit("file_delete", e.src_path)
    def on_opened(self, e): self._emit("file_read", e.src_path, op="open")      # inotify (Linux) only
    def on_moved(self, e):
        dst = e.dest_path.lower()
        if any(k in dst for k in ("usb", "removable", "/media/", "/mnt/")) and not os.path.abspath(e.dest_path).startswith(self.root):
            self._emit("file_copy_usb", e.src_path, dest=e.dest_path)
        else: self._emit("file_write", e.dest_path, op="move")

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--consent", action="store_true"); ap.add_argument("--config")
    ap.add_argument("--dir"); ap.add_argument("--user"); a = ap.parse_args(); require_consent(a)
    cfg = load_config(a.config, DEFAULTS)
    root = os.path.abspath(a.dir or cfg["directory"]); user = a.user or cfg["user"]
    os.makedirs(root, exist_ok=True)
    s = Sender(cfg, "file_monitor"); obs = Observer(); obs.schedule(H(s, user, cfg["device"] or os.uname().nodename if hasattr(os, "uname") else cfg["device"], root), root, recursive=True); obs.start()
    print(f"[file_monitor] watching ONLY {root} as user '{user}' -> {cfg['api_url']}  (Ctrl+C to stop)")
    try:
        while True: time.sleep(1); s.flush()
    except KeyboardInterrupt: obs.stop()
    obs.join(); s.flush()

if __name__ == "__main__": main()
