"""Bajar un feed sin creerle a lo que venga.

DOS COSAS QUE NO SON OBVIAS Y ESTÁN ACÁ POR ALGO

**No se sale por el proxy del sistema.** Cuando el núcleo de la suite está
prendido, el proxy del sistema es SecureProxy. Bajar las listas a través de él
sería que el proxy se filtre a sí mismo mientras se actualiza, con el detalle
divertido de que si una lista bloqueara el dominio del feed, el feed dejaría
de poder actualizarse para siempre. `trust_env=False` corta eso.

**Un 200 no quiere decir que llegó lo que pedimos.** Un portal cautivo de
wifi, un proxy corporativo o una página de mantenimiento contestan 200 con
HTML. El parser no distingue, saca basura tipo `bgcolor="white">`, y como el
conjunto no queda vacío la lista buena se sobreescribe con tres líneas de
HTML. Peor: el panel informa "OK, 3 reglas". Perder el bloqueo entero por
conectarse a la wifi de un hotel es demasiado fácil, así que hay dos filtros:
cada entrada tiene que tener forma de lo que se esperaba, y la lista no puede
encoger más de la mitad de golpe.
"""

import hashlib
import ipaddress
import time

import requests

# Qué fracción de lo que había puede perder una lista de golpe antes de que
# asumamos que la descarga salió mal. Los feeds crecen y encogen todo el
# tiempo, pero pasar de 40.000 entradas a 3 no es que el feed encogió.
FRACCION_MINIMA = 0.5

# Tope de lo que se acepta de un feed. Sin esto, un servidor que responde un
# stream infinito llena la memoria del proceso.
MAXIMO_BYTES = 64 * 1024 * 1024


def es_dominio(texto: str) -> bool:
    if not texto or len(texto) > 253 or " " in texto or "<" in texto or ">" in texto:
        return False
    if "." not in texto or texto.startswith(".") or texto.endswith("."):
        return False
    return all(
        parte and len(parte) <= 63 and all(c.isalnum() or c in "-_" for c in parte)
        for parte in texto.split(".")
    )


def es_ip(texto: str) -> bool:
    try:
        ipaddress.ip_address(texto)
        return True
    except ValueError:
        return False


def es_rango(texto: str) -> bool:
    try:
        ipaddress.ip_network(texto, strict=False)
        return True
    except ValueError:
        return False


VALIDADORES = {"dominio": es_dominio, "ip": es_ip, "rango": es_rango}


def bajar(url: str, timeout: int = 20, sesion=None) -> str:
    """Trae el texto del feed. Lanza `requests.RequestException` si falla."""
    if sesion is None:
        sesion = requests.Session()
        # Nunca por el proxy del sistema: ver el docstring de arriba.
        sesion.trust_env = False
    respuesta = sesion.get(url, timeout=timeout, stream=True)
    respuesta.raise_for_status()
    trozos = []
    total = 0
    for trozo in respuesta.iter_content(chunk_size=65536):
        total += len(trozo)
        if total > MAXIMO_BYTES:
            raise requests.RequestException(
                f"el feed superó los {MAXIMO_BYTES // 1024 // 1024} MB; lo corto")
        trozos.append(trozo)
    return b"".join(trozos).decode("utf-8", "replace")


def bajar_binario(url: str, timeout: int = 60, sesion=None):
    """La respuesta cruda, para lo que no es texto (las bases de GeoIP vienen
    en .csv.gz). Misma regla: nunca por el proxy del sistema."""
    if sesion is None:
        sesion = requests.Session()
        sesion.trust_env = False
    return sesion.get(url, timeout=timeout)


def limpiar(entradas: set, tipo: str) -> tuple[set, int]:
    """Se queda con lo que tiene forma de lo que se esperaba.

    Devuelve (las buenas, cuántas se tiraron). Que el segundo número no sea
    cero es la señal más temprana de que algo raro está contestando.
    """
    validador = VALIDADORES.get(tipo)
    if validador is None:
        return set(entradas), 0
    buenas = {e for e in entradas if validador(e)}
    return buenas, len(entradas) - len(buenas)


def encogio_demasiado(nuevas: int, previas: int,
                      fraccion: float = FRACCION_MINIMA) -> bool:
    """¿Esta lista perdió tanto de golpe que no puede ser real?"""
    if not previas:
        return False
    return nuevas < previas * fraccion


def traer(fuente, previas: int = 0, sesion=None) -> dict:
    """Baja, parsea y valida una fuente. Nunca lanza.

    Devuelve siempre un dict con `ok`, `entradas`, `total`, `descartadas` y
    `error`. Que no lance es deliberado: una fuente caída no puede impedir que
    se actualicen las otras cinco.
    """
    arranque = time.time()
    # Una lista propia es un archivo del disco: no hay nada que bajar, pero SÍ
    # pasa por toda la validación de abajo. Una lista tuya mal escrita tiene
    # que fallar tan ruidosamente como un feed remoto corrupto.
    if str(fuente.url).startswith("file://"):
        texto = ""
        try:
            crudas = fuente.parsear("")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "entradas": set(), "total": 0, "descartadas": 0,
                    "error": f"no pude leer la lista: {exc}", "hash": "",
                    "bytes": 0, "segundos": 0}
        huella = hashlib.sha256(
            "\n".join(sorted(crudas)).encode("utf-8")).hexdigest()
        buenas, descartadas = limpiar(crudas, fuente.tipo)
        if not buenas:
            return {"ok": False, "entradas": set(), "total": 0,
                    "descartadas": descartadas, "hash": huella, "bytes": 0,
                    "segundos": 0,
                    "error": "la lista está vacía o no tiene el formato esperado"}
        return {"ok": True, "entradas": buenas, "total": len(buenas),
                "descartadas": descartadas, "error": "", "hash": huella,
                "bytes": len(huella), "segundos": 0}
    try:
        texto = bajar(fuente.url, timeout=fuente.timeout, sesion=sesion)
    except requests.RequestException as exc:
        return {"ok": False, "entradas": set(), "total": 0, "descartadas": 0,
                "error": str(exc), "hash": "", "bytes": 0,
                "segundos": round(time.time() - arranque, 2)}

    # El hash del archivo CRUDO, antes de parsear. Es lo que permite detectar
    # un feed congelado: uno que contesta 200, se baja entero, y devuelve
    # exactamente los mismos bytes hace diez días. Mirando solo la fecha de la
    # última descarga eso figura como "actualizado hace 14 minutos".
    huella = hashlib.sha256(texto.encode("utf-8", "replace")).hexdigest()
    extra = {"hash": huella, "bytes": len(texto.encode("utf-8", "replace")),
             "segundos": round(time.time() - arranque, 2)}

    crudas = fuente.parsear(texto)
    buenas, descartadas = limpiar(crudas, fuente.tipo)

    if not buenas:
        return {"ok": False, "entradas": set(), "total": 0,
                "descartadas": descartadas,
                "error": "no vino nada con forma de lo que esperábamos "
                         "(¿un portal cautivo contestando HTML?)", **extra}

    if encogio_demasiado(len(buenas), previas):
        return {"ok": False, "entradas": set(), "total": 0,
                "descartadas": descartadas,
                "error": f"vinieron {len(buenas)} entradas y antes había "
                         f"{previas}: es una caída demasiado brusca para ser "
                         f"real, dejo lo anterior", **extra}

    return {"ok": True, "entradas": buenas, "total": len(buenas),
            "descartadas": descartadas, "error": "", **extra}
