import ast

from flask import Flask, request

app = Flask(__name__)


@app.get("/calcular")
def calcular():
    expresion = request.args.get("expr", "0")
    # ruleid: basalto.python.eval-de-entrada
    resultado = eval(expresion)
    # ok: basalto.python.eval-de-entrada
    resultado2 = ast.literal_eval(expresion)
    return {"resultado": resultado, "resultado2": resultado2}
