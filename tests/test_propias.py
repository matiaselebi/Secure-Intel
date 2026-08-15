"""Fase 3: fuentes que agrega quien usa la herramienta.

Lo que más se prueba: que una definición mal escrita no rompa nada, y que una
URL de un esquema raro no llegue nunca a la descarga.
"""

import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from secureintel import descarga, fuentes  # noqa: E402


def _def(**kw):
    base = {"nombre": "Mi lista", "url": "https://ejemplo.com/lista.txt",
            "formato": "lineas", "tipo": "ip", "categoria": "propia"}
    base.update(kw)
    return base


# ------------------------------------------------------ desde el config


def test_una_fuente_propia_bien_definida_entra():
    propias = fuentes.desde_config([_def()])
    assert len(propias) == 1
    assert propias[0].nombre == "Mi lista" and propias[0].tipo == "ip"


def test_no_se_puede_pisar_una_fuente_del_codigo():
    """Si se pudiera, un config mal escrito reemplazaría URLhaus por otra
    cosa sin que nadie lo note."""
    assert fuentes.desde_config([_def(nombre="URLhaus")]) == ()


def test_una_url_que_no_es_http_se_rechaza():
    """Sin este chequeo, `file:///C:/Windows/...` sería una URL válida para
    requests: alguien podría hacer que la herramienta lea un archivo local y
    lo publique como inteligencia de amenazas."""
    for url in ("file:///etc/passwd", "ftp://x/y", "javascript:alert(1)", "x"):
        assert fuentes.desde_config([_def(url=url)]) == (), url


def test_un_formato_o_un_tipo_inventado_se_rechaza():
    assert fuentes.desde_config([_def(formato="xml")]) == ()
    assert fuentes.desde_config([_def(tipo="loquesea")]) == ()


def test_sin_nombre_no_entra():
    assert fuentes.desde_config([_def(nombre="")]) == ()


def test_una_definicion_rota_no_tumba_a_las_demas():
    """Un typo en una fuente tuya no puede dejar sin bajar a las otras seis."""
    propias = fuentes.desde_config([
        _def(nombre="Buena"), "esto no es un mapa", _def(formato="xml"),
        _def(nombre="Otra buena", tipo="dominio")])
    assert [f.nombre for f in propias] == ["Buena", "Otra buena"]


def test_las_propias_se_suman_a_las_del_codigo():
    propias = fuentes.desde_config([_def()])
    elegidas = fuentes.elegir(extra=propias)
    nombres = [f.nombre for f in elegidas]
    assert "URLhaus" in nombres and "Mi lista" in nombres


def test_una_propia_se_puede_pedir_por_nombre():
    propias = fuentes.desde_config([_def()])
    elegidas = fuentes.elegir(["Mi lista"], extra=propias)
    assert [f.nombre for f in elegidas] == ["Mi lista"]


# --------------------------------------------------- listas en archivos


def test_un_archivo_de_la_carpeta_se_vuelve_fuente(tmp_path):
    (tmp_path / "ip_facultad.txt").write_text("1.2.3.4\n5.6.7.8\n", encoding="utf-8")
    propias = fuentes.desde_carpeta(tmp_path)
    assert len(propias) == 1
    assert propias[0].tipo == "ip"
    assert "facultad" in propias[0].nombre


def test_el_prefijo_del_archivo_dice_el_tipo(tmp_path):
    (tmp_path / "dominio_bloqueados.txt").write_text("malo.com\n", encoding="utf-8")
    (tmp_path / "rango_vetados.txt").write_text("10.0.0.0/8\n", encoding="utf-8")
    tipos = {f.tipo for f in fuentes.desde_carpeta(tmp_path)}
    assert tipos == {"dominio", "rango"}


def test_un_archivo_sin_prefijo_conocido_se_ignora(tmp_path):
    (tmp_path / "cualquiercosa.txt").write_text("x\n", encoding="utf-8")
    assert fuentes.desde_carpeta(tmp_path) == ()


def test_una_carpeta_que_no_existe_no_rompe(tmp_path):
    assert fuentes.desde_carpeta(tmp_path / "no-existe") == ()


def test_una_lista_propia_pasa_por_la_misma_validacion(tmp_path):
    """Una lista tuya mal escrita tiene que fallar tan ruidosamente como un
    feed remoto corrupto."""
    (tmp_path / "ip_mias.txt").write_text("1.2.3.4\nesto-no-es-una-ip\n",
                                          encoding="utf-8")
    fuente = fuentes.desde_carpeta(tmp_path)[0]
    datos = descarga.traer(fuente)
    assert datos["ok"]
    assert datos["entradas"] == {"1.2.3.4"}
    assert datos["descartadas"] == 1


def test_una_lista_propia_vacia_se_rechaza(tmp_path):
    (tmp_path / "ip_vacia.txt").write_text("# solo comentarios\n", encoding="utf-8")
    datos = descarga.traer(fuentes.desde_carpeta(tmp_path)[0])
    assert not datos["ok"] and "vacía" in datos["error"]


def test_una_lista_propia_no_sale_a_internet(tmp_path, monkeypatch):
    def explotar(*a, **k):
        raise AssertionError("no tenía que intentar bajar nada")

    monkeypatch.setattr(descarga, "bajar", explotar)
    (tmp_path / "ip_mias.txt").write_text("9.9.9.9\n", encoding="utf-8")
    assert descarga.traer(fuentes.desde_carpeta(tmp_path)[0])["ok"]


def test_una_lista_propia_no_figura_como_vieja_por_no_cambiar(tmp_path):
    """Un archivo local no depende de que un servidor siga publicando."""
    (tmp_path / "ip_mias.txt").write_text("9.9.9.9\n", encoding="utf-8")
    fuente = fuentes.desde_carpeta(tmp_path)[0]
    assert fuente.congelado_horas > 24 * 300


def test_si_cambia_el_archivo_cambia_la_huella(tmp_path):
    archivo = tmp_path / "ip_mias.txt"
    archivo.write_text("1.1.1.1\n", encoding="utf-8")
    primera = descarga.traer(fuentes.desde_carpeta(tmp_path)[0])["hash"]
    archivo.write_text("1.1.1.1\n2.2.2.2\n", encoding="utf-8")
    segunda = descarga.traer(fuentes.desde_carpeta(tmp_path)[0])["hash"]
    assert primera != segunda
