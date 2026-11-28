#!/usr/bin/env python3
"""Start VisualNetwork on http://127.0.0.1:8765

  python3 run.py            live data from this computer and network
  python3 run.py --demo     sample home network, no scanning
  sudo python3 run.py       (macOS) also see ports and connections owned by system processes
"""
import argparse
import sys
import webbrowser

from visualnetwork.server import serve


def main():
    ap = argparse.ArgumentParser(description="VisualNetwork: see everything on your network")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--demo", action="store_true", help="use a sample network instead of live data")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--discover-every", type=int, default=15, metavar="MIN",
                    help="rediscover LAN devices every MIN minutes (0 = only when asked)")
    args = ap.parse_args()

    httpd, _ = serve(args.port, demo=args.demo, auto_discover_minutes=args.discover_every)
    url = f"http://127.0.0.1:{args.port}/"
    print(f"VisualNetwork {'(demo data) ' if args.demo else ''}running at {url}  (Ctrl+C to stop)")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
        sys.exit(0)


if __name__ == "__main__":
    main()
