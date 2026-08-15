"""Secure-Intel: parseo, defensas de descarga, base y lectura."""

import sqlite3
import sys
from pathlib import Path

import pytest
import requests

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from secureintel import descarga, fuentes  # noqa: E402
from secureintel.base import BaseIntel, Intel, dominios_padre  # noqa: E402


# ------------------------------------------------------------- parseo


def test_hostfile_se_queda_con_el_dominio():
    texto = "# comentario\n0.0.0.0 malo.com\n0.0.0.0 OTRO.COM\n\n"
    assert fuentes._hostfile(texto) == {"malo.com", "otro.com"}


def test_de_una_url_se_bloquea_el_dominio_entero():
    """Quien arma phishing rota la ruta cada pocas horas; el dominio dura más."""
    texto = "https://phishing.com/login/banco?x=1\nhttp://phishing.com/otra\n"
    assert fuentes._urls(texto) == {"phishing.com"}


def test_las_lineas_sueltas_ignoran_comentarios():
    assert fuentes._lineas("# hola\n1.2.3.4\n\n5.6.7.8\n") == {"1.2.3.4", "5.6.7.8"}


def test_las_fuentes_no_repiten_nombre():
    nombres = [f.nombre for f in fuentes.FUENTES]
    assert len(nombres) == len(set(nombres))


def test_por_defecto_no_se_baja_lo_opcional():
    elegidas = fuentes.elegir()
    assert "StevenBlack" not in [f.nombre for f in elegidas]
    assert "URLhaus" in [f.nombre for f in elegidas]


def test_una_fuente_inventada_se_ignora_en_vez_de_romper():
    """Un typo en el config no puede dejar las listas sin actualizar."""
    elegidas = fuentes.elegir(["URLhaus", "NoExiste"])
    assert [f.nombre for f in elegidas] == ["URLhaus"]


# ---------------------------------------------- defensas de la descarga


def test_el_html_de_un_portal_cautivo_no_pasa_por_lista_de_dominios():
    """El modo de falla que motivó todo esto.

    Un portal cautivo de wifi contesta 200 con HTML. El parser saca basura,
    el conjunto no queda vacío, y la lista buena se sobreescribe con tres
    líneas de HTML mientras el panel informa «OK, 3 reglas».
    """
    basura = {'bgcolor="white">', "<html>", "no es un dominio"}
    buenas, tiradas = descarga.limpiar(basura, "dominio")
    assert buenas == set()
    assert tiradas == 3


def test_una_lista_que_encoge_a_la_mitad_no_se_acepta():
    assert descarga.encogio_demasiado(nuevas=3, previas=40000)
    assert not descarga.encogio_demasiado(nuevas=39000, previas=40000)


def test_la_primera_bajada_nunca_encoge_demasiado():
    assert not descarga.encogio_demasiado(nuevas=1, previas=0)


def test_traer_no_lanza_cuando_la_fuente_esta_caida(monkeypatch):
    """Una fuente caída no puede impedir que se actualicen las otras cinco."""
    def explotar(*a, **k):
        raise requests.RequestException("sin internet")

    monkeypatch.setattr(descarga, "bajar", explotar)
    datos = descarga.traer(fuentes.POR_NOMBRE["URLhaus"])
    assert not datos["ok"] and datos["entradas"] == set()
    assert "sin internet" in datos["error"]


def test_traer_rechaza_una_respuesta_que_no_parece_la_lista(monkeypatch):
    monkeypatch.setattr(descarga, "bajar", lambda *a, **k: "<html>error 500</html>")
    datos = descarga.traer(fuentes.POR_NOMBRE["URLhaus"])
    assert not datos["ok"]
    assert "portal cautivo" in datos["error"]


# ----------------------------------------------------- dominios padre


def test_un_subdominio_matchea_con_el_dominio_del_feed():
    """Los feeds publican el dominio del sitio, no cada subdominio."""
    assert dominios_padre("login.seguro.ejemplo.com") == [
        "login.seguro.ejemplo.com", "seguro.ejemplo.com", "ejemplo.com"]


def test_nunca_se_llega_al_tld_suelto():
    """Bloquear «com» sería catastrófico."""
    assert "com" not in dominios_padre("ejemplo.com")


# ------------------------------------------------------------- la base


@pytest.fixture()
def base(tmp_path):
    b = BaseIntel(str(tmp_path / "intel.db"))
    yield b, tmp_path / "intel.db"
    b.close()


def test_se_guarda_y_se_lee_un_dominio(base):
    b, ruta = base
    b.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"malo.com"})
    intel = Intel(str(ruta))
    hallazgos = intel.dominio("malo.com")
    assert len(hallazgos) == 1
    assert hallazgos[0]["fuente"] == "URLhaus" and hallazgos[0]["categoria"] == "malware"
    intel.close()


def test_un_subdominio_del_que_esta_en_la_lista_tambien_figura(base):
    b, ruta = base
    b.reemplazar(fuentes.POR_NOMBRE["OpenPhish"], {"ejemplo.com"})
    intel = Intel(str(ruta))
    assert intel.dominio("login.ejemplo.com")
    intel.close()


def test_dos_fuentes_sobre_el_mismo_dominio_se_ven_las_dos(base):
    """Estar en dos listas es más información que estar en una."""
    b, ruta = base
    b.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"doble.com"})
    b.reemplazar(fuentes.POR_NOMBRE["OpenPhish"], {"doble.com"})
    intel = Intel(str(ruta))
    assert {h["fuente"] for h in intel.dominio("doble.com")} == {"URLhaus", "OpenPhish"}
    intel.close()


def test_una_ip_adentro_de_un_rango_de_firehol_se_encuentra(base):
    """Con un archivo de texto esto es recorrer miles de rangos."""
    b, ruta = base
    b.reemplazar(fuentes.POR_NOMBRE["FireHOL"], {"203.0.113.0/24"})
    intel = Intel(str(ruta))
    hallazgos = intel.ip("203.0.113.55")
    assert len(hallazgos) == 1 and hallazgos[0]["valor"] == "203.0.113.0/24"
    assert not intel.ip("198.51.100.1")
    intel.close()


def test_tor_se_pregunta_aparte_porque_no_es_un_veredicto(base):
    b, ruta = base
    b.reemplazar(fuentes.POR_NOMBRE["TOR"], {"185.220.101.1"})
    intel = Intel(str(ruta))
    assert intel.es_tor("185.220.101.1")
    assert not intel.es_tor("8.8.8.8")
    intel.close()


def test_reemplazar_borra_lo_viejo_de_esa_fuente_y_solo_de_esa(base):
    b, ruta = base
    b.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"viejo.com"})
    b.reemplazar(fuentes.POR_NOMBRE["OpenPhish"], {"otro.com"})
    b.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"nuevo.com"})
    intel = Intel(str(ruta))
    assert not intel.dominio("viejo.com")
    assert intel.dominio("nuevo.com")
    assert intel.dominio("otro.com"), "no tenía que tocar la otra fuente"
    intel.close()


def test_el_estado_muestra_las_fuentes_que_fallaron(base):
    """El modo de falla más silencioso: seguir andando con datos de hace un mes."""
    b, ruta = base
    b.anotar("URLhaus", True, 40000)
    b.anotar("OpenPhish", False, 0, "sin internet")
    intel = Intel(str(ruta))
    estado = {e["nombre"]: e for e in intel.estado()}
    assert estado["URLhaus"]["ok"] and estado["URLhaus"]["total"] == 40000
    assert not estado["OpenPhish"]["ok"]
    assert "sin internet" in estado["OpenPhish"]["error"]
    intel.close()


def test_una_ip_que_no_parsea_no_rompe_la_consulta(base):
    b, ruta = base
    intel = Intel(str(ruta))
    assert intel.ip("no-soy-una-ip") == []
    intel.close()


# ------------------------------------------------------- solo lectura


def test_el_lector_no_puede_escribir_ni_por_error(base):
    """`mode=ro` es una garantía del driver, no una promesa nuestra."""
    b, ruta = base
    b.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"malo.com"})
    intel = Intel(str(ruta))
    with pytest.raises(sqlite3.OperationalError):
        intel._con.execute("DELETE FROM indicadores")
    intel.close()


def test_sin_base_todo_contesta_que_no_sabe(tmp_path):
    """Que falte Secure-Intel no puede romper a los que lo usan."""
    intel = Intel(str(tmp_path / "no-existe.db"))
    assert not intel.disponible()
    assert intel.dominio("ejemplo.com") == []
    assert intel.ip("1.2.3.4") == []
    assert intel.estado() == []
    assert not intel.es_tor("1.2.3.4")


# ------------------------------------------------- feeds congelados


def test_se_detecta_un_feed_que_se_baja_bien_y_no_cambia(base):
    """El modo de falla que nadie ve.

    URLhaus contesta 200, se baja entero, y devuelve exactamente los mismos
    bytes hace diez días. Mirando solo la fecha de descarga eso figura como
    «actualizado hace 14 minutos» y la inteligencia está congelada.
    """
    b, ruta = base
    b.anotar("URLhaus", True, 100, huella="aaa", ahora=1_000_000)
    # Diez días bajando cada hora y trayendo siempre lo mismo.
    for i in range(1, 241):
        b.anotar("URLhaus", True, 100, huella="aaa",
                 ahora=1_000_000 + i * 3600)
    intel = Intel(str(ruta))
    fila = intel.estado(ahora=1_000_000 + 240 * 3600)[0]
    assert fila["salud"] == "critica"
    assert "no cambia" in fila["por_que"]
    intel.close()


def test_si_el_contenido_cambia_la_fuente_esta_fresca(base):
    b, ruta = base
    b.anotar("URLhaus", True, 100, huella="aaa", ahora=1_000_000)
    b.anotar("URLhaus", True, 105, huella="bbb", ahora=1_000_000 + 3600)
    intel = Intel(str(ruta))
    fila = intel.estado(ahora=1_000_000 + 3600)[0]
    assert fila["salud"] == "fresca" and not fila["por_que"]
    intel.close()


def test_feodo_sin_novedades_no_es_una_falla(base):
    """Feodo puede quedar quieto legítimamente cuando no hay C2 activos."""
    b, ruta = base
    b.anotar("Feodo Tracker", True, 5, huella="igual", ahora=1_000_000)
    for dia in range(1, 11):
        b.anotar("Feodo Tracker", True, 5, huella="igual",
                 ahora=1_000_000 + dia * 86400)
    intel = Intel(str(ruta))
    fila = intel.estado(ahora=1_000_000 + 10 * 86400)[0]
    assert fila["salud"] == "fresca"
    assert "sin novedades" in fila["por_que"]
    intel.close()


def test_la_fecha_del_ultimo_cambio_real_no_se_pisa(base):
    """Pisarla borraría el único dato que permite decir «hace ocho días»."""
    b, ruta = base
    b.anotar("URLhaus", True, 100, huella="aaa", ahora=1_000_000)
    b.anotar("URLhaus", True, 100, huella="aaa", ahora=1_000_000 + 100_000)
    fila = b._con.execute("SELECT cambio_contenido FROM fuentes").fetchone()
    assert fila[0] == 1_000_000


def test_cada_fuente_tiene_su_propio_umbral():
    """Con un umbral único, o GeoIP figura en rojo siempre, o un URLhaus
    congelado hace una semana pasa desapercibido."""
    assert fuentes.POR_NOMBRE["URLhaus"].critico_horas == 24
    assert fuentes.POR_NOMBRE["StevenBlack"].critico_horas > 24


def test_una_fuente_recien_bajada_no_esta_vieja(base):
    b, ruta = base
    b.anotar("URLhaus", True, 100, huella="aaa", ahora=1_000_000)
    intel = Intel(str(ruta))
    assert intel.estado(ahora=1_000_000 + 60)[0]["salud"] == "fresca"
    intel.close()


def test_una_fuente_que_no_baja_hace_dias_es_critica(base):
    b, ruta = base
    b.anotar("URLhaus", True, 100, huella="aaa", ahora=1_000_000)
    intel = Intel(str(ruta))
    fila = intel.estado(ahora=1_000_000 + 3 * 86400)[0]
    assert fila["salud"] == "critica" and "sin actualizarse" in fila["por_que"]
    intel.close()


def test_una_fuente_que_fallo_es_critica_y_cuenta_las_fallas(base):
    b, ruta = base
    b.anotar("URLhaus", False, 0, "sin internet", ahora=1_000_000)
    b.anotar("URLhaus", False, 0, "sin internet", ahora=1_000_100)
    intel = Intel(str(ruta))
    fila = intel.estado(ahora=1_000_100)[0]
    assert fila["salud"] == "critica"
    assert "2 seguida" in fila["por_que"]
    intel.close()


def test_una_bajada_buena_borra_el_contador_de_fallas(base):
    b, ruta = base
    b.anotar("URLhaus", False, 0, "error", ahora=1_000_000)
    b.anotar("URLhaus", True, 10, huella="aaa", ahora=1_000_100)
    fila = b._con.execute("SELECT fallas_seguidas FROM fuentes").fetchone()
    assert fila[0] == 0


# ---------------------------------------------------- historial


def test_queda_historial_de_cada_intento(base):
    """Es la auditoría de qué inteligencia usaba la suite en cada momento."""
    b, ruta = base
    b.anotar("URLhaus", True, 100, huella="aaa", ahora=1_000_000)
    b.anotar("URLhaus", True, 142, huella="bbb", ahora=1_000_100)
    b.anotar("OpenPhish", False, 0, "sin internet", ahora=1_000_200)
    intel = Intel(str(ruta))
    filas = intel.historial()
    assert len(filas) == 3
    assert filas[0]["fuente"] == "OpenPhish" and not filas[0]["ok"]
    urlhaus = [f for f in filas if f["fuente"] == "URLhaus"]
    assert urlhaus[0]["diferencia"] == 42
    assert urlhaus[0]["antes"] == 100 and urlhaus[0]["despues"] == 142
    intel.close()


def test_el_historial_no_crece_para_siempre(base):
    b, ruta = base
    for i in range(2100):
        b.anotar("URLhaus", True, i, huella=f"h{i}", ahora=1_000_000 + i)
    total = b._con.execute("SELECT COUNT(*) FROM actualizaciones").fetchone()[0]
    assert total <= 2000


def test_una_base_vieja_se_migra_sin_perder_nada(tmp_path):
    """Borrarla y empezar de cero sería tirar el historial de amenazas."""
    ruta = tmp_path / "vieja.db"
    con = sqlite3.connect(str(ruta))
    con.execute("CREATE TABLE fuentes (nombre TEXT PRIMARY KEY, ultima REAL, "
                "ok INTEGER, total INTEGER, error TEXT)")
    con.execute("INSERT INTO fuentes VALUES ('URLhaus', 1000, 1, 999, '')")
    con.commit()
    con.close()

    b = BaseIntel(str(ruta))
    b.anotar("URLhaus", True, 1000, huella="aaa", ahora=2000)
    fila = b._con.execute("SELECT total, huella FROM fuentes").fetchone()
    assert fila[0] == 1000 and fila[1] == "aaa"
    b.close()
