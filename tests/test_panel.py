"""El panel de Secure-Intel y sus defensas.

Se usan sockets crudos y no `requests` para poder mandar cabeceras que un
cliente normal no manda (`Origin`, `Sec-Fetch-Site`, un `Host` inventado):
son justo las que hacen falta para probar las defensas.
"""

import socket
import sys
import threading
import time
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from secureintel import fuentes  # noqa: E402
from secureintel.base import BaseIntel  # noqa: E402
from secureintel.config_loader import DashboardConfig  # noqa: E402
from secureintel.dashboard import build_dashboard_server, hace_cuanto  # noqa: E402


@pytest.fixture()
def panel(tmp_path):
    ruta = tmp_path / "intel.db"
    base = BaseIntel(str(ruta))
    base.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"malo.com"})
    base.anotar("URLhaus", True, 1)
    base.anotar("OpenPhish", False, 0, "sin internet")
    base.close()
    pedidos = []
    servidor = build_dashboard_server(
        "127.0.0.1", 0, str(ruta),
        actualizar_ahora=lambda *a: pedidos.append(1),
    )
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    time.sleep(0.2)
    try:
        yield servidor.server_address[1], pedidos
    finally:
        servidor.shutdown()


def _pedir(puerto, ruta, extra="", host=None, metodo="GET"):
    con = socket.create_connection(("127.0.0.1", puerto), timeout=5)
    try:
        con.sendall(
            f"{metodo} {ruta} HTTP/1.1\r\nHost: {host or f'127.0.0.1:{puerto}'}\r\n"
            f"{extra}Content-Length: 0\r\nConnection: close\r\n\r\n".encode())
        con.settimeout(5)
        datos = b""
        try:
            while len(datos) < 500_000:
                trozo = con.recv(8192)
                if not trozo:
                    break
                datos += trozo
        except socket.timeout:
            pass
        return datos.decode("utf-8", "replace")
    finally:
        con.close()


def test_el_puerto_no_choca_con_el_resto_de_la_suite():
    """8888/8889 proxy, 8890 dns, 8891 vpn, 8892 hips, 8899 center."""
    assert DashboardConfig().port == 8893
    assert DashboardConfig().port not in (8888, 8889, 8890, 8891, 8892, 8899)


def test_health_contesta_ok(panel):
    puerto, _ = panel
    assert "ok" in _pedir(puerto, "/health")


def test_la_pagina_muestra_cada_fuente(panel):
    puerto, _ = panel
    pagina = _pedir(puerto, "/")
    assert "URLhaus" in pagina and "OpenPhish" in pagina


def test_una_fuente_que_fallo_se_ve_como_tal(panel):
    """El modo de falla más silencioso: seguir andando con datos viejos."""
    puerto, _ = panel
    pagina = _pedir(puerto, "/")
    assert "falló" in pagina
    assert "sin internet" in pagina


def test_el_boton_de_actualizar_actualiza(panel):
    puerto, pedidos = panel
    respuesta = _pedir(puerto, "/actualizar", metodo="POST")
    assert "303" in respuesta.split("\r\n")[0]
    time.sleep(0.3)
    assert pedidos, "no se llamó a la actualización"


def test_un_get_no_puede_actualizar_ni_apagar(panel):
    puerto, pedidos = panel
    for ruta in ("/actualizar", "/apagar"):
        respuesta = _pedir(puerto, ruta)
        assert "405" in respuesta.split("\r\n")[0]
    time.sleep(0.2)
    assert not pedidos


def test_una_web_cualquiera_no_puede_hacerte_bajar_los_feeds(panel):
    """Sin CSRF, cualquier página te dispara seis descargas cuando quiera."""
    puerto, pedidos = panel
    respuesta = _pedir(puerto, "/actualizar",
                       extra="Origin: https://sitio-malicioso.com\r\n"
                             "Sec-Fetch-Site: cross-site\r\n",
                       metodo="POST")
    assert "403" in respuesta.split("\r\n")[0]
    time.sleep(0.2)
    assert not pedidos


def test_tampoco_se_puede_apagar_desde_otra_web(panel):
    puerto, _ = panel
    respuesta = _pedir(puerto, "/apagar",
                       extra="Referer: https://sitio-malicioso.com/x\r\n",
                       metodo="POST")
    assert "403" in respuesta.split("\r\n")[0]


def test_un_host_inventado_se_rechaza(panel):
    """DNS rebinding: sin esto, el JavaScript de otro puede LEER la respuesta."""
    puerto, _ = panel
    respuesta = _pedir(puerto, "/", host="malicioso.com")
    assert "403" in respuesta.split("\r\n")[0]


def test_la_api_de_estado_devuelve_json(panel):
    puerto, _ = panel
    respuesta = _pedir(puerto, "/api/estado")
    assert "application/json" in respuesta
    assert "URLhaus" in respuesta


def test_sin_base_el_panel_abre_igual_y_lo_dice(tmp_path):
    """Que no haya datos no puede ser una pantalla en blanco ni un error 500."""
    servidor = build_dashboard_server("127.0.0.1", 0, str(tmp_path / "no-existe.db"))
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    time.sleep(0.2)
    try:
        pagina = _pedir(servidor.server_address[1], "/")
        assert "200" in pagina.split("\r\n")[0]
        assert "Todavía no se bajó ningún feed" in pagina
    finally:
        servidor.shutdown()


def test_hace_cuanto_se_lee_en_castellano():
    assert hace_cuanto(0.5) == "hace 30 min"
    assert hace_cuanto(5) == "hace 5 h"
    assert hace_cuanto(72) == "hace 3 días"


def test_las_comas_de_las_oraciones_no_se_vuelven_puntos(panel):
    """Formatear los miles con un replace global rompe el texto.

    «SecureProxy. SecureDNS y SecureHIPS» en vez de «SecureProxy, SecureDNS y
    SecureHIPS»: el bug clásico de arreglar el formato en el lugar equivocado.
    """
    puerto, _ = panel
    pagina = _pedir(puerto, "/")
    assert "SecureProxy, SecureDNS y SecureHIPS" in pagina


def test_los_miles_van_con_punto():
    from secureintel.dashboard import miles
    assert miles(41230) == "41.230"
    assert miles(0) == "0"


def test_la_portada_enlaza_el_buscador_y_usa_post_para_las_acciones(panel):
    puerto, _ = panel
    pagina = _pedir(puerto, "/")
    assert "href=\"/buscar\"" in pagina
    assert 'method="post" action="/actualizar"' in pagina
    assert 'method="post" action="/apagar"' in pagina


# ---------------------------------------------------------------- el .bat


def _bat() -> str:
    return (RAIZ / "SecureIntel.bat").read_text(encoding="utf-8", errors="replace")


def test_el_bat_existe():
    """Era el único de los cinco proyectos sin su menú propio."""
    assert (RAIZ / "SecureIntel.bat").exists()


def test_el_bat_usa_el_puerto_y_los_scripts_que_existen():
    """Un .bat que apunta a un script inexistente falla recién al usarlo."""
    texto = _bat()
    assert "8893" in texto
    for script in ("run_intel.py", "stop_intel.py", "actualizar.py",
                   "actualizar_geoip.py"):
        assert script in texto, script
        assert (RAIZ / "scripts" / script).exists(), script


def test_el_bat_no_pide_permisos_de_administrador():
    """Secure-Intel no toca el firewall, ni el proxy, ni el DNS del sistema.

    Pedir el UAC para bajar archivos públicos a una carpeta propia
    acostumbraría a dar el «sí» sin mirar, que es el hábito que una
    herramienta de seguridad no tiene que enseñar.
    """
    # Solo las líneas de comando, sin los REM: el comentario que explica por
    # qué NO se usa `/rl highest` contiene esas palabras, y buscarlas en el
    # archivo entero daría un falso positivo.
    ordenes = [l for l in _bat().splitlines()
               if l.strip() and not l.strip().upper().startswith("REM")]
    for linea in ordenes:
        assert "RunAs" not in linea, linea
        assert "/rl highest" not in linea, linea


def test_el_bat_avisa_si_falta_el_venv():
    """Es exactamente lo que hacía fallar a SecureCenter con WinError 2."""
    texto = _bat()
    assert "python -m venv venv" in texto
    assert "SecureCenter" in texto


def test_el_bat_aclara_que_apagado_no_es_estar_sin_proteccion():
    texto = _bat()
    assert "no te deja sin proteccion" in texto.lower()


def test_el_nombre_de_la_tarea_coincide_con_el_que_usa_securecenter():
    """Si no coinciden, «quitar inicio automático» desde el Center no la borra."""
    assert "SecureIntelAutostart" in _bat()


# ------------------------------------------------------------ buscador


@pytest.fixture()
def con_datos(tmp_path):
    from secureintel.base import BaseIntel
    ruta = tmp_path / "intel.db"
    b = BaseIntel(str(ruta))
    b.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"malware.com"})
    b.reemplazar(fuentes.POR_NOMBRE["OpenPhish"], {"malware.com", "phish.com"})
    b.reemplazar(fuentes.POR_NOMBRE["Feodo Tracker"], {"203.0.113.7"})
    b.reemplazar(fuentes.POR_NOMBRE["FireHOL"], {"198.51.100.0/24"})
    b.reemplazar(fuentes.POR_NOMBRE["TOR"], {"185.220.101.9"})
    b.anotar("URLhaus", True, 1, huella="a")
    b.close()
    servidor = build_dashboard_server("127.0.0.1", 0, str(ruta))
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    time.sleep(0.2)
    try:
        yield servidor.server_address[1]
    finally:
        servidor.shutdown()


def test_el_tipo_se_detecta_solo(tmp_path):
    """Pedirle al que investiga que clasifique lo que vino a averiguar sería
    al revés."""
    from secureintel.base import BaseIntel, Intel
    ruta = tmp_path / "i.db"
    BaseIntel(str(ruta)).close()
    intel = Intel(str(ruta))
    assert intel.buscar("1.2.3.4")["tipo"] == "ip"
    assert intel.buscar("ejemplo.com")["tipo"] == "dominio"
    assert intel.buscar("10.0.0.0/8")["tipo"] == "rango"
    intel.close()


def test_buscar_un_dominio_muestra_todas_sus_fuentes(con_datos):
    pagina = _pedir(con_datos, "/buscar?q=malware.com")
    assert "URLhaus" in pagina and "OpenPhish" in pagina
    assert "2 fuente(s)" in pagina


def test_buscar_una_ip_dentro_de_un_rango_la_encuentra(con_datos):
    pagina = _pedir(con_datos, "/buscar?q=198.51.100.42")
    assert "FireHOL" in pagina


def test_lo_que_no_figura_se_dice_sin_decir_que_es_seguro(con_datos):
    """«No lo encontramos» no es «es seguro», y el panel no puede sugerirlo."""
    pagina = _pedir(con_datos, "/buscar?q=inocente.com")
    assert "no figura en ninguno de los feeds" in pagina
    assert "no quiere decir que sea seguro" in pagina


def test_el_buscador_no_emite_veredictos(con_datos):
    pagina = _pedir(con_datos, "/buscar?q=malware.com")
    assert "no una decisión" in pagina


def test_tor_se_muestra_como_dato_y_no_como_veredicto(con_datos):
    pagina = _pedir(con_datos, "/buscar?q=185.220.101.9")
    assert "TOR" in pagina and "dato, no veredicto" in pagina


def test_un_subdominio_encuentra_al_dominio_del_feed(con_datos):
    assert "OpenPhish" in _pedir(con_datos, "/buscar?q=login.phish.com")


def test_el_buscador_escapa_lo_que_le_escriban(con_datos):
    """Lo que se busca lo escribe una persona, pero el panel no puede confiar."""
    pagina = _pedir(con_datos, "/buscar?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert "<script>alert" not in pagina


def test_sin_consulta_se_ofrecen_las_fuentes_para_explorar(con_datos):
    pagina = _pedir(con_datos, "/buscar")
    assert "Explorar por fuente" in pagina
    assert "URLhaus" in pagina


def test_se_puede_explorar_una_fuente(con_datos):
    pagina = _pedir(con_datos, "/buscar?f=OpenPhish")
    assert "phish.com" in pagina
    assert "malware.com" in pagina


def test_explorar_una_fuente_no_muestra_las_otras(con_datos):
    assert "203.0.113.7" not in _pedir(con_datos, "/buscar?f=OpenPhish")


def test_la_primera_aparicion_no_se_resetea_en_cada_actualizacion(tmp_path):
    """Si se reseteara, el dato más útil para investigar («¿esto es nuevo o
    lo venimos viendo hace un mes?») valdría siempre «hoy»."""
    from secureintel.base import BaseIntel, Intel
    ruta = tmp_path / "i.db"
    b = BaseIntel(str(ruta))
    b.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"viejo.com"})
    primero = b._con.execute(
        "SELECT primero FROM indicadores WHERE valor='viejo.com'").fetchone()[0]
    time.sleep(0.02)
    b.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"viejo.com", "nuevo.com"})
    intel = Intel(str(ruta))
    hallazgo = intel.dominio("viejo.com")[0]
    assert hallazgo["primero"] == primero
    nuevo = intel.dominio("nuevo.com")[0]
    assert nuevo["primero"] > primero
    intel.close()
    b.close()
