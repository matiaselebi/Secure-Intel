import ast
from pathlib import Path


def test_el_apagado_ordenado_usa_post():
    ruta = Path(__file__).resolve().parent.parent / "scripts" / "stop_intel.py"
    arbol = ast.parse(ruta.read_text(encoding="utf-8"))
    pedidos = [
        nodo for nodo in ast.walk(arbol)
        if isinstance(nodo, ast.Call)
        and isinstance(nodo.func, ast.Attribute)
        and nodo.func.attr == "Request"
    ]
    assert len(pedidos) == 1
    metodo = next(
        (k.value for k in pedidos[0].keywords if k.arg == "method"), None)
    assert isinstance(metodo, ast.Constant) and metodo.value == "POST"
