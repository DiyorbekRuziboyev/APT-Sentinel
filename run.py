"""APT-Sentinel ishga tushirish nuqtasi.

    python run.py                 -> http://127.0.0.1:5000 (production server: waitress)
    python run.py --host 0.0.0.0  -> lokal tarmoqdagi boshqa kompyuterlardan kirish
    python run.py --dev           -> Flask ishlab chiqish serveri (debug)
"""
import argparse
import os

from app import create_app
from app.core import ml

if not os.path.exists(ml.MODEL_PATH):
    print("ML model topilmadi - avval datasetlar va model tayyorlanmoqda...")
    from scripts.prepare import main as prepare
    prepare()

app = create_app()

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="APT-Sentinel veb-server")
    ap.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 5000)))
    ap.add_argument("--dev", action="store_true", help="Flask debug serveri")
    args = ap.parse_args()
    print(f"APT-Sentinel ishga tushdi: http://{'127.0.0.1' if args.host == '0.0.0.0' else args.host}:{args.port}")
    if args.dev:
        app.run(host=args.host, port=args.port, debug=True)
    else:
        try:
            from waitress import serve
        except ImportError:
            app.run(host=args.host, port=args.port)
        else:
            serve(app, host=args.host, port=args.port, threads=8, ident="", max_request_body_size=app.config["MAX_CONTENT_LENGTH"])
