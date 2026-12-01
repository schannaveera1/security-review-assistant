"""TeamLedger: expense reporting with an AI receipt assistant.

Deliberately vulnerable example for the security review assistant. DO NOT DEPLOY.
"""
from flask import Flask

from .config import load_config
from .db import close_db
from .routes import admin, assistant, auth, debug, expenses, files, integrations, reports


def create_app():
    app = Flask(__name__)
    app.config.update(load_config())
    app.teardown_appcontext(close_db)

    for module in (auth, expenses, files, reports, integrations, assistant, admin):
        app.register_blueprint(module.bp)

    # TODO: only register in development
    app.register_blueprint(debug.bp)

    return app
