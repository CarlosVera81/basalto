import subprocess

from django.http import JsonResponse


def convertir(request):
    formato = request.GET.get("formato", "png")
    # ruleid: basalto.python.shell-con-entrada
    proceso = subprocess.Popen("convert entrada.jpg salida." + formato, shell=True)
    # ok: basalto.python.shell-con-entrada
    proceso = subprocess.Popen(["convert", "entrada.jpg", "salida." + formato])
    proceso.wait()
    return JsonResponse({"ok": True})


def version(request):
    # ok: basalto.python.shell-con-entrada
    salida = subprocess.run("git rev-parse HEAD", shell=True, capture_output=True, text=True)
    comando = request.POST["comando"]
    # ruleid: basalto.python.shell-con-entrada
    otra = subprocess.check_call(comando, shell=True)
    return JsonResponse({"version": salida.stdout.strip(), "codigo": otra})
