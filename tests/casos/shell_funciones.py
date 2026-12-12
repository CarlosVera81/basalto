import asyncio
import os
import shlex
import subprocess
from subprocess import run

LIMPIAR = "rm -rf /tmp/cache"


def comprimir(archivo: str):
    # ruleid: basalto.python.shell-con-entrada
    subprocess.run(f"gzip {archivo}", shell=True)
    # ruleid: basalto.python.shell-con-entrada
    subprocess.check_output("tar -czf out.tgz " + archivo, shell=True)
    # ruleid: basalto.python.shell-con-entrada
    os.system("rm " + archivo)
    # ruleid: basalto.python.shell-con-entrada
    os.popen(f"cat {archivo}")
    # ruleid: basalto.python.shell-con-entrada
    run(archivo, shell=True)
    # ruleid: basalto.python.shell-con-entrada
    subprocess.getoutput("file " + archivo)
    # ruleid: basalto.python.shell-con-entrada
    subprocess.call(["bash", "-c", f"wc -l {archivo}"])
    # ok: basalto.python.shell-con-entrada
    subprocess.run(["gzip", archivo], check=True)
    # ok: basalto.python.shell-con-entrada
    subprocess.run("ls -la", shell=True)
    # ok: basalto.python.shell-con-entrada
    os.system("clear")
    # ok: basalto.python.shell-con-entrada
    os.system(LIMPIAR)
    # ok: basalto.python.shell-con-entrada
    subprocess.run(f"gzip {shlex.quote(archivo)}", shell=True)
    orden = "tar -czf out.tgz " + shlex.quote(archivo)
    # ok: basalto.python.shell-con-entrada
    subprocess.run(orden, shell=True)
    # ok: basalto.python.shell-con-entrada
    subprocess.run(["ls", archivo], shell=True)
    # ok: basalto.python.shell-con-entrada
    subprocess.call(["bash", "-c", "make build"])


async def en_segundo_plano(archivo: str):
    # ruleid: basalto.python.shell-con-entrada
    p = await asyncio.create_subprocess_shell("gzip " + archivo)
    # ruleid: basalto.python.shell-con-entrada
    q = await asyncio.create_subprocess_exec("sh", "-c", f"gzip {archivo}")
    # ok: basalto.python.shell-con-entrada
    r = await asyncio.create_subprocess_exec("gzip", "--", archivo)
    return await asyncio.gather(p.wait(), q.wait(), r.wait())
