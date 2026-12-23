"""Start TrustLayer: the V2V simulation, fleet-learning lab and dashboard.

    python run.py            then open http://127.0.0.1:8765

Author: Harshit Rajput
"""
import argparse
import threading
import webbrowser

from trustlayer.server import serve

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--seed", type=int, default=None, help="random seed for a repeatable run")
    ap.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    args = ap.parse_args()
    if args.open:
        threading.Timer(1.0, lambda: webbrowser.open(f"http://127.0.0.1:{args.port}")).start()
    serve(args.port, args.seed)
