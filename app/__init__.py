"""APT-Sentinel - tarmoq trafigini chuqur tahlil qilish orqali APT hujumlarini
aniqlash va oldini olish tizimi."""
import os
import secrets

from flask import Flask

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def create_app():
    app = Flask(__name__)
    key_file = os.path.join(BASE_DIR, "instance", "secret.key")
    os.makedirs(os.path.dirname(key_file), exist_ok=True)
    if not os.path.exists(key_file):
        with open(key_file, "w") as f:
            f.write(secrets.token_hex(32))
    with open(key_file) as f:
        app.config["SECRET_KEY"] = f.read().strip()
    app.config.update(
        DATABASE=os.path.join(BASE_DIR, "instance", "sentinel.db"),
        UPLOAD_DIR=os.path.join(BASE_DIR, "instance", "uploads"),
        DATA_DIR=os.path.join(BASE_DIR, "data"),
        MAX_CONTENT_LENGTH=200 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)

    from . import db, views
    db.init_db(app)
    app.register_blueprint(views.bp)
    views.register_filters(app)
    return app
