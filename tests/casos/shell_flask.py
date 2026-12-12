import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.post("/comprimir")
def comprimir():
    archivo = request.form["archivo"]
    # ruleid: basalto.python.shell-con-entrada
    subprocess.run(f"gzip {archivo}", shell=True, check=True)
    # ok: basalto.python.shell-con-entrada
    subprocess.run(["gzip", "--", archivo], check=True)
    # ok: basalto.python.shell-con-entrada
    subprocess.run(f"gzip {shlex.quote(archivo)}", shell=True, check=True)
    return {"ok": True}


@app.get("/ping")
def ping():
    host = request.args.get("host", "localhost")
    # ruleid: basalto.python.shell-con-entrada
    salida = subprocess.check_output("ping -c 1 " + host, shell=True)
    # ruleid: basalto.python.shell-con-entrada
    salida = subprocess.check_output(["sh", "-c", "ping -c 1 " + host])
    # ok: basalto.python.shell-con-entrada
    salida = subprocess.check_output(["ping", "-c", "1", host])
    return {"bytes": len(salida)}
