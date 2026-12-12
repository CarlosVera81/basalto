import asyncio
import os
import subprocess

from fastapi import FastAPI

app = FastAPI()


@app.get("/dns")
async def dns(dominio: str):
    # ruleid: basalto.python.shell-con-entrada
    proceso = await asyncio.create_subprocess_shell(f"nslookup {dominio}", stdout=asyncio.subprocess.PIPE)
    # ok: basalto.python.shell-con-entrada
    proceso = await asyncio.create_subprocess_exec("nslookup", dominio, stdout=asyncio.subprocess.PIPE)
    salida, _ = await proceso.communicate()
    return {"bytes": len(salida)}


@app.delete("/archivos/{nombre}")
def borrar(nombre: str):
    # ruleid: basalto.python.shell-con-entrada
    os.system("rm -f /tmp/subidas/" + nombre)
    # ok: basalto.python.shell-con-entrada
    os.system("rm -rf /tmp/cache")
    return {"ok": True}


@app.get("/info")
def info(paquete: str):
    # ruleid: basalto.python.shell-con-entrada
    estado, texto = subprocess.getstatusoutput(f"pip show {paquete}")
    # ok: basalto.python.shell-con-entrada
    r = subprocess.run(["pip", "show", "--", paquete], capture_output=True, text=True)
    return {"estado": estado, "largo": len(texto) + len(r.stdout)}
