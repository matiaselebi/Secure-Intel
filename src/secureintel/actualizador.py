"""Bajar todo y dejarlo donde cada proyecto lo espera.

Vive en el paquete y no en `scripts/` a propósito: SecureProxy y SecureDNS lo
importan para actualizar sus listas sin duplicar una sola URL. `scripts/
actualizar.py` es solo la línea de comandos que llama a esto.
"""

import errno
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path

from . import descarga, fuentes
from .base import BaseIntel, Intel


@contextmanager
def bloqueo_de_actualizacion(ruta):
    """Candado nativo entre procesos; se libera incluso si el proceso muere."""
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    archivo = open(ruta, "a+b")  # noqa: SIM115 - vive durante todo el context manager
    adquirido = False
    try:
        if archivo.seek(0, os.SEEK_END) == 0:
            archivo.write(b"\0")
            archivo.flush()
        archivo.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(archivo.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(archivo.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            adquirido = True
        except BlockingIOError:
            pass
        except OSError as exc:
            if os.name != "nt" or exc.errno not in (errno.EACCES, errno.EAGAIN):
                raise
        yield adquirido
    finally:
        if adquirido:
            archivo.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(archivo.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(archivo.fileno(), fcntl.LOCK_UN)
        archivo.close()


def _escribir_texto(destino: Path, texto: str) -> None:
    """Escribe sin dejar nunca un archivo a medias.

    Los proyectos que leen estos archivos los recargan cada 15 segundos desde
    otro hilo. Con un `open(w)` normal hay una ventana en la que la lista se
    lee vacía, y en esa ventana pasa tráfico que debería bloquearse. Por eso
    se escribe a un temporal y se renombra, que es una operación atómica.
    """
    destino.parent.mkdir(parents=True, exist_ok=True)
    fd, temporal = tempfile.mkstemp(
        dir=str(destino.parent), prefix=destino.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(texto)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporal, destino)
    except BaseException:
        try:
            os.unlink(temporal)
        except OSError:
            pass
        raise


def escribir_atomico(destino: Path, lineas, nota: str) -> None:
    """La lista pelada, que es lo que lee SecureProxy."""
    contenido = [
        "# Generado por Secure-Intel. NO editar a mano: se sobreescribe.",
        f"# {nota}",
        f"# Total: {len(lineas)}",
        "",
    ] + sorted(lineas)
    _escribir_texto(destino, "\n".join(contenido) + "\n")


def escribir_por_categoria(destino: Path, por_categoria: dict, nota: str) -> None:
    """El formato que lee SecureDNS: bloques con `# categoria: X` adelante.

    Esas marcas no son un comentario cualquiera. El resolutor las lee para
    saber de qué es cada dominio, y con eso arma lo que muestra el panel
    cuando algo se bloquea. Escribirle una lista plana le apagaría las
    categorías sin que nada falle a la vista.
    """
    total = sum(len(v) for v in por_categoria.values())
    partes = [
        "# Generado por Secure-Intel. NO editar a mano: se sobreescribe.",
        f"# {nota}",
        f"# Total: {total}",
        "#",
        "# Las líneas '# categoria: X' no son un comentario cualquiera: el",
        "# resolutor las lee para saber de qué es cada dominio.",
    ]
    for categoria, valores in por_categoria.items():
        if not valores:
            continue
        partes.append(f"\n# categoria: {categoria}")
        partes.extend(sorted(valores))
    _escribir_texto(destino, "\n".join(partes) + "\n")


def actualizar(cfg, forzar: bool = False, solo=None) -> dict:
    """Baja feeds una sola vez aunque Intel y Proxy coincidan al pedirlo."""
    ruta_db = cfg.resolve_path(cfg.base.ruta)
    candado = Path(str(ruta_db) + ".update.lock")
    with bloqueo_de_actualizacion(candado) as adquirido:
        if not adquirido:
            print("[Secure-Intel] ya hay otra actualización corriendo, la salteo")
            return {}
        return _actualizar_sin_bloqueo(cfg, forzar=forzar, solo=solo)


def _actualizar_sin_bloqueo(cfg, forzar: bool = False, solo=None) -> dict:
    """Baja lo que haga falta. Devuelve un resumen por fuente."""
    ruta_db = cfg.resolve_path(cfg.base.ruta)
    # Las propias se arman ANTES de elegir, para que se puedan nombrar en
    # `fuentes.solo` igual que las del código.
    propias = fuentes.desde_config(getattr(cfg.fuentes, "propias", ()))
    carpeta = getattr(cfg.fuentes, "carpeta_propias", "")
    if carpeta:
        propias += fuentes.desde_carpeta(cfg.resolve_path(carpeta))
    if propias:
        print(f"[Secure-Intel] {len(propias)} fuente(s) propia(s): "
              + ", ".join(f.nombre for f in propias))
    elegidas = fuentes.elegir(
        solo or cfg.fuentes.solo or None,
        incluir_opcionales=cfg.fuentes.incluir_opcionales,
        extra=propias,
    )
    if not elegidas:
        print("[Secure-Intel] no quedó ninguna fuente para bajar")
        return {}

    base = BaseIntel(str(ruta_db))
    lectura = Intel(str(ruta_db))
    frescura = {e["nombre"]: e["hace_horas"] for e in lectura.estado() if e["ok"]}
    lectura.close()

    resumen = {}
    try:
        for fuente in elegidas:
            horas = frescura.get(fuente.nombre)
            if not forzar and horas is not None and horas < cfg.fuentes.horas_entre_bajadas:
                print(f"[Secure-Intel] {fuente.nombre}: fresca (hace {horas} h), la salteo")
                resumen[fuente.nombre] = {"ok": True, "total": base.cuantas_tiene(fuente.nombre),
                                          "salteada": True}
                continue

            previas = base.cuantas_tiene(fuente.nombre)
            print(f"[Secure-Intel] bajando {fuente.nombre}...")
            datos = descarga.traer(fuente, previas=previas)
            if not datos["ok"]:
                print(f"[Secure-Intel] {fuente.nombre}: {datos['error']}")
                # Se anota la falla PERO no se toca lo que ya estaba. Una
                # fuente caída tiene que dejar las listas viejas puestas.
                base.anotar(fuente.nombre, False, previas, datos["error"],
                            huella=datos.get("hash", ""),
                            bytes_=datos.get("bytes", 0),
                            segundos=datos.get("segundos", 0))
                resumen[fuente.nombre] = {"ok": False, "total": previas,
                                          "error": datos["error"]}
                continue

            if datos["descartadas"]:
                print(f"[Secure-Intel] {fuente.nombre}: se tiraron "
                      f"{datos['descartadas']} entradas con formato raro")
            total = base.reemplazar(fuente, datos["entradas"])
            anotado = base.anotar(fuente.nombre, True, total,
                                  huella=datos.get("hash", ""),
                                  bytes_=datos.get("bytes", 0),
                                  segundos=datos.get("segundos", 0))
            diferencia = anotado["despues"] - anotado["antes"]
            signo = f"+{diferencia}" if diferencia > 0 else str(diferencia)
            if anotado["cambio"]:
                print(f"[Secure-Intel] {fuente.nombre}: {total:,} entradas "
                      f"({signo})".replace(",", "."))
            else:
                # Que no cambie una vez es normal. Que no cambie durante días
                # es una falla remota, y el panel la marca con el mismo
                # criterio que usa esta línea.
                print(f"[Secure-Intel] {fuente.nombre}: {total:,} entradas "
                      f"(el contenido no cambió)".replace(",", "."))
            resumen[fuente.nombre] = {"ok": True, "total": total,
                                      "cambio": anotado["cambio"],
                                      "diferencia": diferencia}
    finally:
        base.close()

    if cfg.exportar.habilitado:
        exportar(cfg, ruta_db)
    return resumen


# Qué archivo de texto espera cada proyecto, y con qué adentro. Esta tabla es
# el contrato de la migración: mientras estos archivos existan con este
# contenido, SecureProxy y SecureDNS funcionan igual que antes.
#
# El `formato` no es un detalle menor. SecureProxy lee una lista pelada, pero
# SecureDNS lee un archivo con marcas `# categoria: malware` antes de cada
# bloque, y las usa para saber de qué es cada dominio y mostrarlo en su panel.
# Exportarle una lista plana no le rompería el bloqueo, pero le apagaría las
# categorías en silencio: todo pasaría a figurar sin categoría y nadie
# entendería por qué. Es justo el tipo de detalle que se pierde en una
# migración apurada.
PLANO = "plano"
POR_CATEGORIA = "por_categoria"

EXPORTACIONES = (
    ("proxy", "data/blocklist_feeds.txt", "dominio", ("malware", "phishing"),
     "dominios de malware y phishing (URLhaus + OpenPhish)", PLANO),
    ("proxy", "data/ip_blocklist_feeds.txt", "ip", ("c2",),
     "IPs de comando y control (Feodo Tracker)", PLANO),
    ("proxy", "data/ip_ranges_feeds.txt", "rango", ("mala_reputacion",),
     "rangos de mala reputación (FireHOL nivel 1)", PLANO),
    ("dns", "data/blocklist_feeds.txt", "dominio", ("malware", "phishing"),
     "dominios de malware y phishing (URLhaus + OpenPhish)", POR_CATEGORIA),
    ("dns", "data/blocklist_adtracker.txt", "dominio", ("publicidad",),
     "publicidad y rastreadores (StevenBlack)", POR_CATEGORIA),
)


def exportar(cfg, ruta_db) -> int:
    """Deja los archivos de texto que los otros proyectos ya leían.

    Por qué no se cambia el motor de filtrado de cada uno para que consulte la
    base: porque esos motores andan, están probados, y están en el camino de
    cada conexión. Cambiarlos es un riesgo que esta migración no necesita
    correr. El objetivo era que la URL de un feed viva en un solo lugar, y eso
    ya se cumple con que los archivos se generen desde acá.
    """
    intel = Intel(str(ruta_db))
    if not intel.disponible():
        print("[Secure-Intel] no pude abrir la base para exportar")
        return 0
    escritos = 0
    try:
        for clave, relativo, tipo, categorias, nota, formato in EXPORTACIONES:
            carpeta = getattr(cfg.exportar, clave, "")
            if not carpeta:
                continue
            destino = Path(carpeta) / relativo
            if not destino.parent.parent.exists():
                print(f"[Secure-Intel] no encuentro {destino.parent.parent}, salteo")
                continue
            # Por categoría y en este orden: un dominio que está en las dos
            # listas se queda en la más grave. Decir "phishing" de algo que
            # URLhaus marcó como malware sería quedarse corto, y repetirlo en
            # los dos bloques haría que el resolutor lo cuente dos veces.
            por_categoria = {}
            vistos = set()
            for categoria in categorias:
                valores = intel.valores(tipo, categoria) - vistos
                if valores:
                    por_categoria[categoria] = valores
                    vistos |= valores
            if not vistos:
                # Sin datos no se pisa el archivo: dejar uno vacío es apagar
                # el bloqueo del otro proyecto en silencio.
                print(f"[Secure-Intel] nada para exportar a {destino}, lo dejo como está")
                continue
            if formato == POR_CATEGORIA:
                escribir_por_categoria(destino, por_categoria, nota)
            else:
                escribir_atomico(destino, vistos, nota)
            print(f"[Secure-Intel] {len(vistos):,} entradas -> {destino}".replace(",", "."))
            escritos += 1
    finally:
        intel.close()
    return escritos
