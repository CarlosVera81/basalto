import jwt
from django.conf import settings
from django.http import HttpResponseForbidden, JsonResponse


def token_de(request):
    return request.headers.get("Authorization", "").removeprefix("Bearer ")


def cuenta_api_antigua(request):
    # ruleid: basalto.python.jwt-sin-verificar
    datos = jwt.decode(token_de(request), settings.SECRET_KEY, verify=False)
    return JsonResponse({"usuario": datos["sub"]})


def cuenta_api_antigua_verificada(request):
    try:
        # ok: basalto.python.jwt-sin-verificar
        datos = jwt.decode(token_de(request), settings.SECRET_KEY, verify=True, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return HttpResponseForbidden()
    return JsonResponse({"usuario": datos["sub"]})


def cuenta_rs256(request):
    try:
        # ok: basalto.python.jwt-sin-verificar
        datos = jwt.decode(
            token_de(request),
            settings.JWT_CLAVE_PUBLICA,
            algorithms=["RS256"],
            audience="api.ejemplo.com",
        )
    except jwt.InvalidTokenError:
        return HttpResponseForbidden()
    return JsonResponse({"usuario": datos["sub"]})


def cuenta_solo_none(request):
    # ruleid: basalto.python.jwt-sin-verificar
    datos = jwt.decode(token_de(request), None, algorithms=["none"])
    return JsonResponse({"usuario": datos["sub"]})


class MiddlewareJWT:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        token = token_de(request)
        if token:
            # ruleid: basalto.python.jwt-sin-verificar
            request.usuario_jwt = jwt.decode(token, options={"verify_signature": False})["sub"]
        return self.get_response(request)
