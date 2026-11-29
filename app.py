#!/usr/bin/env python3
"""VisualNetwork in its own window (WebKit on macOS, Edge WebView2 on Windows) instead of a browser tab.

  .venv/bin/python app.py            live data
  .venv/bin/python app.py --demo     sample network
  sudo .venv/bin/python app.py       (macOS) include system processes' ports

Needs `pip install pywebview psutil`. `python build.py` packages it as VisualNetwork.app / VisualNetwork.exe.
"""
import argparse
import os
import socket
import sys
import threading

from visualnetwork import paths
from visualnetwork.server import serve

if paths.FROZEN and sys.stderr is None:
    # A windowed app has no console; without this, any print or traceback would crash the server thread.
    os.makedirs(paths.DATA, exist_ok=True)
    sys.stdout = sys.stderr = open(paths.LOG, "a", buffering=1, encoding="utf-8")


def unblock_downloaded_files():
    """Remove the "downloaded from the internet" mark from the bundled files.

    Windows copies that mark (the Zone.Identifier stream) onto every file unzipped from a downloaded zip, and
    .NET Framework refuses to load a marked DLL, so pywebview's Python.Runtime.dll fails and no window opens.
    Removing the stream is what "Unblock" in the file's Properties does.
    """
    if not (paths.FROZEN and sys.platform == "win32"):
        return
    base = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
    for root, _, files in os.walk(base):
        for name in files:
            if name.lower().endswith(".dll"):
                try:
                    os.remove(os.path.join(root, name) + ":Zone.Identifier")
                except OSError:
                    pass  # not marked, or a read-only install folder


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    ap = argparse.ArgumentParser(description="VisualNetwork desktop window")
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--view", default="", help="open a view directly, e.g. constellation.html")
    ap.add_argument("--discover-every", type=int, default=15, metavar="MIN")
    args, _ = ap.parse_known_args()  # Finder can add its own arguments when launching a bundle
    unblock_downloaded_files()
    try:
        import webview
    except ImportError:
        sys.exit("pywebview is not installed: pip install pywebview  (or use run.py for the browser version)")

    port = free_port()
    httpd, _ = serve(port, demo=args.demo, auto_discover_minutes=args.discover_every)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    # The server only accepts its own localhost Host header, so the window must use this exact origin.
    webview.create_window("VisualNetwork" + (" (demo)" if args.demo else ""), f"http://127.0.0.1:{port}/{args.view}",
                          width=1440, height=900, min_size=(900, 600), background_color="#05070d")
    webview.start()
    httpd.shutdown()


if __name__ == "__main__":
    main()
