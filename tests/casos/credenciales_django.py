import json

from django import forms
from django.contrib.auth import authenticate, login
from django.contrib.auth.hashers import make_password
from django.contrib.auth.models import User
from django.http import JsonResponse


class Registro(forms.Form):
    usuario = forms.CharField()
    password = forms.CharField(widget=forms.PasswordInput)


def cambiar_password(request):
    usuario = request.user
    # ruleid: basalto.python.contrasena-en-claro
    usuario.password = request.POST["password"]
    usuario.save()
    return JsonResponse({"ok": True})


def registrar(request):
    # ruleid: basalto.python.contrasena-en-claro
    User.objects.create(username=request.POST["usuario"], password=request.POST["password"])
    return JsonResponse({"ok": True})


def registrar_con_formulario(request):
    formulario = Registro(request.POST)
    if formulario.is_valid():
        usuario = User(username=formulario.cleaned_data["usuario"])
        # ruleid: basalto.python.contrasena-en-claro
        usuario.password = formulario.cleaned_data["password"]
        usuario.save()
    return JsonResponse({"ok": True})


def restablecer(request, usuario_id):
    datos = json.loads(request.body)
    # ruleid: basalto.python.contrasena-en-claro
    User.objects.filter(pk=usuario_id).update(password=datos["password"])
    return JsonResponse({"ok": True})


def cambiar_password_seguro(request):
    usuario = request.user
    # ok: basalto.python.contrasena-en-claro
    usuario.set_password(request.POST["password"])
    usuario.save()
    return JsonResponse({"ok": True})


def registrar_seguro(request):
    # ok: basalto.python.contrasena-en-claro
    User.objects.create_user(request.POST["usuario"], password=request.POST["password"])
    return JsonResponse({"ok": True})


def restablecer_seguro(request, usuario_id):
    datos = json.loads(request.body)
    # ok: basalto.python.contrasena-en-claro
    User.objects.filter(pk=usuario_id).update(password=make_password(datos["password"]))
    return JsonResponse({"ok": True})


def ingresar(request):
    # ok: basalto.python.contrasena-en-claro
    usuario = authenticate(request, username=request.POST["usuario"], password=request.POST["password"])
    if usuario is not None:
        login(request, usuario)
    return JsonResponse({"ok": usuario is not None})
