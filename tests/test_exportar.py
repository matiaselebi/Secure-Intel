"""La exportación a los archivos que ya leían SecureProxy y SecureDNS.

Esta es la parte que puede romper otros dos proyectos que hoy funcionan, así
que es la que más tests tiene. La regla que ordena todo: **ante la duda, dejar
el archivo anterior**. Un archivo vacío o a medias apaga el bloqueo del otro
proyecto en silencio, que es peor que no haber actualizado.
"""

import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))
sys.path.insert(0, str(RAIZ / "scripts"))

from secureintel import actualizador as actualizar  # noqa: E402
from secureintel import fuentes  # noqa: E402
from secureintel.base import BaseIntel  # noqa: E402
from secureintel.config_loader import Config  # noqa: E402


@pytest.fixture()
def armado(tmp_path):
    """Una base con datos y dos carpetas que simulan proxy y dns."""
    ruta = tmp_path / "intel.db"
    base = BaseIntel(str(ruta))
    base.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"malware.com"})
    base.reemplazar(fuentes.POR_NOMBRE["OpenPhish"], {"phishing.com"})
    base.reemplazar(fuentes.POR_NOMBRE["Feodo Tracker"], {"203.0.113.1"})
    base.reemplazar(fuentes.POR_NOMBRE["FireHOL"], {"198.51.100.0/24"})
    base.reemplazar(fuentes.POR_NOMBRE["StevenBlack"], {"publicidad.com"})
    base.close()

    cfg = Config()
    for clave in ("proxy", "dns"):
        carpeta = tmp_path / clave
        (carpeta / "data").mkdir(parents=True)
        setattr(cfg.exportar, clave, str(carpeta))
    return cfg, ruta, tmp_path


def _leer(path: Path) -> set[str]:
    return {
        linea.strip() for linea in path.read_text(encoding="utf-8").splitlines()
        if linea.strip() and not linea.startswith("#")
    }


def test_el_proxy_recibe_sus_tres_archivos(armado):
    cfg, ruta, tmp = armado
    actualizar.exportar(cfg, ruta)
    data = tmp / "proxy" / "data"
    assert _leer(data / "blocklist_feeds.txt") == {"malware.com", "phishing.com"}
    assert _leer(data / "ip_blocklist_feeds.txt") == {"203.0.113.1"}
    assert _leer(data / "ip_ranges_feeds.txt") == {"198.51.100.0/24"}


def test_el_dns_recibe_los_suyos_y_separados(armado):
    """El DNS tiene la publicidad en un archivo aparte, y tiene que seguir así."""
    cfg, ruta, tmp = armado
    actualizar.exportar(cfg, ruta)
    data = tmp / "dns" / "data"
    assert _leer(data / "blocklist_feeds.txt") == {"malware.com", "phishing.com"}
    assert _leer(data / "blocklist_adtracker.txt") == {"publicidad.com"}


def test_el_archivo_dice_que_no_se_edita_a_mano(armado):
    cfg, ruta, tmp = armado
    actualizar.exportar(cfg, ruta)
    texto = (tmp / "proxy" / "data" / "blocklist_feeds.txt").read_text(encoding="utf-8")
    assert "NO editar a mano" in texto
    assert "Secure-Intel" in texto


def test_sin_datos_no_se_pisa_el_archivo_que_ya_estaba(tmp_path):
    """Escribir una lista vacía apaga el bloqueo del otro proyecto en silencio."""
    ruta = tmp_path / "intel.db"
    BaseIntel(str(ruta)).close()  # base vacía
    cfg = Config()
    carpeta = tmp_path / "proxy"
    (carpeta / "data").mkdir(parents=True)
    cfg.exportar.proxy = str(carpeta)
    cfg.exportar.dns = ""
    anterior = carpeta / "data" / "blocklist_feeds.txt"
    anterior.write_text("viejo.com\n", encoding="utf-8")

    actualizar.exportar(cfg, ruta)
    assert _leer(anterior) == {"viejo.com"}


def test_si_un_proyecto_no_esta_instalado_se_saltea(armado):
    cfg, ruta, tmp = armado
    cfg.exportar.dns = str(tmp / "no-existe")
    actualizar.exportar(cfg, ruta)  # no tiene que romper
    assert (tmp / "proxy" / "data" / "blocklist_feeds.txt").exists()


def test_la_escritura_es_atomica_y_no_deja_temporales(armado):
    """Los otros proyectos recargan estos archivos cada 15 segundos.

    Con un `open(w)` normal hay una ventana en la que la lista se lee vacía, y
    en esa ventana pasa tráfico que debería bloquearse.
    """
    cfg, ruta, tmp = armado
    actualizar.exportar(cfg, ruta)
    sobrantes = list((tmp / "proxy" / "data").glob("*.tmp"))
    assert not sobrantes


def test_exportar_dos_veces_deja_lo_mismo(armado):
    cfg, ruta, tmp = armado
    actualizar.exportar(cfg, ruta)
    primera = _leer(tmp / "proxy" / "data" / "blocklist_feeds.txt")
    actualizar.exportar(cfg, ruta)
    assert _leer(tmp / "proxy" / "data" / "blocklist_feeds.txt") == primera


def test_la_publicidad_no_se_cuela_en_la_lista_de_malware(armado):
    """Son decisiones distintas: una es seguridad, la otra es comodidad."""
    cfg, ruta, tmp = armado
    actualizar.exportar(cfg, ruta)
    assert "publicidad.com" not in _leer(tmp / "proxy" / "data" / "blocklist_feeds.txt")
    assert "publicidad.com" not in _leer(tmp / "dns" / "data" / "blocklist_feeds.txt")


# ------------------------------------------------- el formato del DNS


def test_el_dns_recibe_las_marcas_de_categoria(armado):
    """No son un comentario cualquiera: el resolutor las lee.

    Exportarle una lista plana no le rompería el bloqueo, pero le apagaría
    las categorías en silencio, y nadie entendería por qué el panel dejó de
    decir de qué es cada dominio.
    """
    cfg, ruta, tmp = armado
    actualizar.exportar(cfg, ruta)
    texto = (tmp / "dns" / "data" / "blocklist_feeds.txt").read_text(encoding="utf-8")
    assert "# categoria: malware" in texto
    assert "# categoria: phishing" in texto
    assert texto.index("# categoria: malware") < texto.index("malware.com")


def test_el_proxy_no_recibe_marcas_de_categoria(armado):
    """El proxy lee una lista pelada y no espera secciones."""
    cfg, ruta, tmp = armado
    texto = (tmp / "proxy" / "data" / "blocklist_feeds.txt")
    actualizar.exportar(cfg, ruta)
    assert "# categoria:" not in texto.read_text(encoding="utf-8")


def test_un_dominio_en_dos_listas_queda_en_la_mas_grave(tmp_path):
    """Repetirlo en los dos bloques haría que el resolutor lo cuente dos veces."""
    ruta = tmp_path / "intel.db"
    base = BaseIntel(str(ruta))
    base.reemplazar(fuentes.POR_NOMBRE["URLhaus"], {"doble.com"})
    base.reemplazar(fuentes.POR_NOMBRE["OpenPhish"], {"doble.com"})
    base.close()
    cfg = Config()
    carpeta = tmp_path / "dns"
    (carpeta / "data").mkdir(parents=True)
    cfg.exportar.dns = str(carpeta)
    cfg.exportar.proxy = ""

    actualizar.exportar(cfg, ruta)
    texto = (carpeta / "data" / "blocklist_feeds.txt").read_text(encoding="utf-8")
    assert texto.count("doble.com") == 1
    malware = texto.index("# categoria: malware")
    assert texto.index("doble.com") > malware
