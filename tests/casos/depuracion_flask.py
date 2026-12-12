import asyncio
import os

from flask import Flask
from flask_socketio import SocketIO
from werkzeug.serving import run_simple

app = Flask(__name__)
# ruleid: basalto.python.depuracion-activa
app.config["DEBUG"] = True
socketio = SocketIO(app)


def crear_app():
    aplicacion = Flask(__name__)
    # ruleid: basalto.python.depuracion-activa
    aplicacion.config.update(DEBUG=True, SECRET_KEY=os.environ["SECRET_KEY"])
    # ok: basalto.python.depuracion-activa
    aplicacion.config["DEBUG"] = os.environ.get("FLASK_DEBUG") == "1"
    # ok: basalto.python.depuracion-activa
    aplicacion.config.update(DEBUG=False)
    return aplicacion


@app.route("/")
def inicio():
    return "ok"


async def tareas_de_fondo():
    await asyncio.sleep(0)


def servir_con_socketio():
    # ruleid: basalto.python.depuracion-activa
    socketio.run(app, host="0.0.0.0", debug=True)


def servir_con_werkzeug():
    # ruleid: basalto.python.depuracion-activa
    run_simple("localhost", 5000, app, use_debugger=True, use_reloader=True)


def servir_segun_entorno():
    if os.environ.get("FLASK_ENV") == "development":
        # ok: basalto.python.depuracion-activa
        app.run(debug=True)
    else:
        # ok: basalto.python.depuracion-activa
        app.run(host="0.0.0.0", debug=os.environ.get("FLASK_DEBUG") == "1")
    # ok: basalto.python.depuracion-activa
    asyncio.run(tareas_de_fondo(), debug=True)


if __name__ == "__main__":
    # ruleid: basalto.python.depuracion-activa
    app.debug = True
    # ruleid: basalto.python.depuracion-activa
    app.run(host="0.0.0.0", port=5000, debug=True)
