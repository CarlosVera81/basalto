import os

from flask import Blueprint, Flask, jsonify, redirect, render_template, request, url_for
from flask_login import login_required
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
csrf = CSRFProtect()
api = Blueprint("api", __name__)


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    # ruleid: basalto.python.csrf-desactivado
    WTF_CSRF_ENABLED = False


class TestingConfig(Config):
    TESTING = True
    # ok: basalto.python.csrf-desactivado
    WTF_CSRF_ENABLED = False


class Tarea(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    titulo = db.Column(db.String(200))
    visitas = db.Column(db.Integer, default=0)


def crear_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    # ruleid: basalto.python.csrf-desactivado
    app.config["WTF_CSRF_CHECK_DEFAULT"] = False
    # ruleid: basalto.python.csrf-desactivado
    app.config.update(SESSION_COOKIE_SAMESITE="None", SESSION_COOKIE_SECURE=True)
    # ok: basalto.python.csrf-desactivado
    app.config["WTF_CSRF_TIME_LIMIT"] = None
    db.init_app(app)
    csrf.init_app(app)
    # ruleid: basalto.python.csrf-desactivado
    csrf.exempt(api)
    app.register_blueprint(api)
    return app


app = crear_app()


@app.route("/tareas/<int:id>/borrar")
@login_required
def borrar_tarea(id):
    db.session.delete(db.get_or_404(Tarea, id))
    # ruleid: basalto.python.get-cambia-estado
    db.session.commit()
    return redirect(url_for("listar"))


@app.get("/tareas/<int:id>")
def ver_tarea(id):
    tarea = db.get_or_404(Tarea, id)
    tarea.visitas += 1
    # ruleid: basalto.python.get-cambia-estado
    db.session.commit()
    return render_template("tarea.html", tarea=tarea)


@app.route("/tareas", methods=["POST"])
# ruleid: basalto.python.csrf-desactivado
@csrf.exempt
def crear_tarea():
    db.session.add(Tarea(titulo=request.form["titulo"]))
    # ok: basalto.python.get-cambia-estado
    db.session.commit()
    return redirect(url_for("listar"))


@app.route("/tareas/<int:id>/borrar", methods=["POST"])
@login_required
def borrar_tarea_post(id):
    db.session.delete(db.get_or_404(Tarea, id))
    # ok: basalto.python.get-cambia-estado
    db.session.commit()
    return redirect(url_for("listar"))


@app.route("/tareas")
def listar():
    # ok: basalto.python.get-cambia-estado
    tareas = db.session.execute(db.select(Tarea)).scalars().all()
    return jsonify([t.titulo for t in tareas])
