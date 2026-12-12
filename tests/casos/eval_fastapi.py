import ast

from fastapi import FastAPI

app = FastAPI()


@app.post("/ejecutar")
def ejecutar(codigo: str):
    # ruleid: basalto.python.eval-de-entrada
    exec(compile(codigo, "<entrada>", "exec"))
    # ok: basalto.python.eval-de-entrada
    valor = ast.literal_eval(codigo)
    return {"valor": valor}
