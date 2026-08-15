"""Las fuentes públicas de amenazas, definidas UNA sola vez.

POR QUÉ ESTE ARCHIVO ES EL CORAZÓN DEL PROYECTO

Antes de Secure-Intel, la URL de URLhaus estaba escrita en dos lugares:
`secure-proxy/scripts/update_blocklist.py` y
`secure-dns/scripts/update_blocklist.py`. Igual OpenPhish. Y las dos bases de
db-ip estaban en cuatro. El día que abuse.ch cambie una URL, arreglás uno,
verificás que anda, y el otro se queda bajando un 404 en silencio: el archivo
viejo sigue ahí, el panel sigue diciendo que hay 40.000 reglas, y nadie se
entera hasta que pasa algo.

Eso es lo que este archivo arregla. No mejora el rendimiento ni agrega una
capacidad nueva: mejora el mantenimiento, que es la clase de mejora que se
nota recién cuando algo se rompe.

CADA FUENTE DECLARA CÓMO SE PARSEA

El formato de cada feed es parte de la fuente, no del que la usa. URLhaus
publica un hostfile (`0.0.0.0 dominio.com`), OpenPhish publica URLs enteras y
Feodo publica una IP por línea. Poner ese conocimiento acá es lo que permite
que agregar una fuente nueva sea agregar una entrada a esta lista y nada más.
"""

from dataclasses import dataclass, field
from urllib.parse import urlsplit

# Los tipos de indicador que maneja la base. Cada uno se busca distinto:
# el dominio por igualdad (y por sus dominios padre), la IP por igualdad, y
# el rango por comparación numérica contra un intervalo.
DOMINIO = "dominio"
IP = "ip"
RANGO = "rango"


def _hostfile(texto: str) -> set[str]:
    """Formato `0.0.0.0 dominio.com`, una línea por dominio."""
    salida = set()
    for linea in texto.splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#"):
            continue
        partes = linea.split()
        if len(partes) == 2:
            salida.add(partes[1].lower())
    return salida


def _urls(texto: str) -> set[str]:
    """URLs enteras: nos quedamos con el dominio.

    Se bloquea el dominio completo y no la URL puntual a propósito. Quien
    arma una campaña de phishing rota la ruta cada pocas horas; el dominio
    dura mucho más.
    """
    salida = set()
    for linea in texto.splitlines():
        linea = linea.strip()
        if not linea:
            continue
        host = urlsplit(linea).hostname
        if host:
            salida.add(host.lower())
    return salida


def _lineas(texto: str) -> set[str]:
    """Una entrada por línea, con comentarios que empiezan en #."""
    return {
        linea.strip() for linea in texto.splitlines()
        if linea.strip() and not linea.strip().startswith("#")
    }


@dataclass(frozen=True)
class Fuente:
    nombre: str
    url: str
    tipo: str
    categoria: str
    parsear: object
    # Qué explicar cuando alguien pregunta de dónde salió un bloqueo. El panel
    # de las otras herramientas muestra esto tal cual.
    descripcion: str = ""
    timeout: int = 20
    # Fuentes que no se bajan por defecto. La de publicidad es enorme y muchos
    # ya la tienen cubierta con un bloqueador en el navegador.
    opcional: bool = False
    etiquetas: tuple = field(default_factory=tuple)
    # Cuántas horas puede pasar sin actualizarse antes de que preocupe. Dos
    # números y no uno, porque "viejo" no significa lo mismo en todos: URLhaus
    # publica varias veces por día y a las 24 horas ya es una anomalía; la base
    # de GeoIP se publica una vez por mes y a los 30 días está perfecta.
    # Con un solo umbral para todos, o marcás GeoIP en rojo siempre, o dejás
    # pasar un URLhaus congelado hace una semana.
    aviso_horas: float = 12
    critico_horas: float = 24
    # Y cuántas horas puede pasar sin que el CONTENIDO cambie. Es distinto de
    # lo anterior: un feed puede bajarse bien todos los días y devolver
    # exactamente el mismo archivo, que es una falla remota silenciosa.
    congelado_horas: float = 72
    # Algunos feeds pueden quedar legítimamente quietos aunque se regeneren.
    vigilar_cambios: bool = True


FUENTES = (
    Fuente(
        nombre="URLhaus",
        url="https://urlhaus.abuse.ch/downloads/hostfile/",
        tipo=DOMINIO, categoria="malware", parsear=_hostfile,
        descripcion="dominios que están repartiendo malware ahora mismo",
    ),
    Fuente(
        nombre="OpenPhish",
        url="https://openphish.com/feed.txt",
        tipo=DOMINIO, categoria="phishing", parsear=_urls,
        descripcion="dominios usados en campañas de phishing activas",
    ),
    Fuente(
        nombre="Feodo Tracker",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        tipo=IP, categoria="c2", parsear=_lineas,
        descripcion="servidores de comando y control de botnets conocidas "
                    "(Dridex, Emotet, TrickBot, QakBot)",
        vigilar_cambios=False,
    ),
    Fuente(
        nombre="FireHOL",
        url=("https://raw.githubusercontent.com/firehol/blocklist-ipsets/"
             "master/firehol_level1.netset"),
        tipo=RANGO, categoria="mala_reputacion", parsear=_lineas, timeout=30,
        descripcion="rangos de red de spam, malware y hosting a prueba de "
                    "denuncias, en la recopilación más conservadora del proyecto",
        aviso_horas=24, critico_horas=72, congelado_horas=240,
    ),
    Fuente(
        nombre="TOR",
        url="https://check.torproject.org/torbulkexitlist",
        tipo=IP, categoria="tor", parsear=_lineas,
        descripcion="nodos de salida de la red TOR. No son maliciosos por sí "
                    "mismos: es información, no un veredicto",
        aviso_horas=24, critico_horas=72, congelado_horas=168,
    ),
    Fuente(
        nombre="StevenBlack",
        url="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        tipo=DOMINIO, categoria="publicidad", parsear=_hostfile,
        descripcion="publicidad y rastreadores. Es grande y mucha gente ya lo "
                    "tiene cubierto con un bloqueador en el navegador",
        opcional=True, aviso_horas=48, critico_horas=168, congelado_horas=336,
    ),
)

POR_NOMBRE = {f.nombre: f for f in FUENTES}

# ------------------------------------------------------- fuentes propias
#
# Las seis de arriba están escritas en el código porque su formato es parte
# del proyecto. Las de acá las agrega quien lo usa, desde el config o dejando
# un archivo, y por eso todo lo que viene de afuera se valida antes de creerle.

FORMATOS = {"hostfile": _hostfile, "urls": _urls, "lineas": _lineas}
TIPOS = (DOMINIO, IP, RANGO)

# Solo http y https. Un feed es una URL que escribe el usuario, y sin esta
# lista `file:///C:/Windows/...` o `ftp://` serían URLs válidas para requests:
# alguien podría hacer que la herramienta lea un archivo local y lo publique
# como si fuera inteligencia de amenazas.
ESQUEMAS = ("http", "https")


def _url_aceptable(url: str) -> str:
    from urllib.parse import urlsplit as _split

    partes = _split((url or "").strip())
    if partes.scheme not in ESQUEMAS:
        return f"la URL tiene que empezar con http:// o https:// (vino «{url}»)"
    if not partes.netloc:
        return f"«{url}» no tiene servidor"
    return ""


def desde_config(definiciones) -> tuple:
    """Fuentes propias definidas en el config. Ignora las que están mal.

    Una definición inválida se avisa y se saltea, en vez de cortar la
    actualización: un typo en una fuente que agregaste no puede dejar sin
    bajar a las otras seis.
    """
    salida = []
    for i, dato in enumerate(definiciones or ()):
        if not isinstance(dato, dict):
            print(f"[Secure-Intel] fuente propia #{i + 1}: no es un mapa, la ignoro")
            continue
        nombre = str(dato.get("nombre") or "").strip()
        url = str(dato.get("url") or "").strip()
        formato = str(dato.get("formato") or "lineas").strip().lower()
        tipo = str(dato.get("tipo") or "").strip().lower()
        categoria = str(dato.get("categoria") or "propia").strip().lower()

        problema = ""
        if not nombre:
            problema = "le falta el nombre"
        elif nombre in POR_NOMBRE:
            # Si se pudiera pisar una fuente del código, un config mal escrito
            # reemplazaría URLhaus por otra cosa sin que nadie lo note.
            problema = f"«{nombre}» ya existe y no se puede pisar"
        elif formato not in FORMATOS:
            problema = f"formato «{formato}» desconocido (usá: {', '.join(FORMATOS)})"
        elif tipo not in TIPOS:
            problema = f"tipo «{tipo}» desconocido (usá: {', '.join(TIPOS)})"
        else:
            problema = _url_aceptable(url)
        if problema:
            print(f"[Secure-Intel] fuente propia «{nombre or i + 1}»: {problema}")
            continue

        salida.append(Fuente(
            nombre=nombre, url=url, tipo=tipo, categoria=categoria,
            parsear=FORMATOS[formato],
            descripcion=str(dato.get("descripcion") or "fuente propia"),
            aviso_horas=float(dato.get("aviso_horas", 24)),
            critico_horas=float(dato.get("critico_horas", 72)),
            congelado_horas=float(dato.get("congelado_horas", 240)),
        ))
    return tuple(salida)


def _lista_local(ruta) -> object:
    """Devuelve un parser que ignora el argumento y lee el archivo.

    Las listas propias no se bajan de internet: son un archivo que dejaste en
    `data/propias/`. Se envuelven como fuente igual para que pasen por la
    MISMA validación, el mismo control de encogimiento y el mismo historial
    que las de afuera. Una lista propia mal escrita tiene que fallar igual de
    ruidosamente que un feed remoto corrupto.
    """
    from pathlib import Path as _Path

    def leer(_texto_ignorado: str) -> set:
        try:
            crudo = _Path(ruta).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return set()
        return _lineas(crudo)

    return leer


def desde_carpeta(carpeta) -> tuple:
    """Cada `.txt` de `data/propias/` es una fuente más.

    El tipo sale del nombre del archivo: `ips-de-la-facultad.txt` no dice
    nada, pero `ip_...`, `dominio_...` o `rango_...` sí. Es más simple que un
    formulario y no hay nada que se pueda escribir mal.
    """
    from pathlib import Path as _Path

    carpeta = _Path(carpeta)
    if not carpeta.is_dir():
        return ()
    salida = []
    for archivo in sorted(carpeta.glob("*.txt")):
        prefijo = archivo.stem.split("_", 1)[0].lower()
        tipo = {"ip": IP, "ips": IP, "dominio": DOMINIO, "dominios": DOMINIO,
                "rango": RANGO, "rangos": RANGO}.get(prefijo)
        if tipo is None:
            print(f"[Secure-Intel] {archivo.name}: el nombre tiene que empezar "
                  f"con ip_, dominio_ o rango_ para saber qué contiene")
            continue
        nombre = f"Propia: {archivo.stem.split('_', 1)[-1] or archivo.stem}"
        salida.append(Fuente(
            nombre=nombre, url=f"file://{archivo}", tipo=tipo,
            categoria="propia", parsear=_lista_local(archivo),
            descripcion=f"lista propia, desde {archivo.name}",
            # Un archivo local no "envejece": no depende de que un servidor
            # de afuera siga publicando. Los umbrales van altísimos para que
            # no figure en rojo por no haber cambiado en un mes.
            aviso_horas=24 * 365, critico_horas=24 * 365,
            congelado_horas=24 * 365,
        ))
    return tuple(salida)


def todas(propias=(), carpeta=None) -> dict:
    """Las del código más las que agregó quien lo usa, por nombre."""
    mapa = dict(POR_NOMBRE)
    for fuente in tuple(propias) + (desde_carpeta(carpeta) if carpeta else ()):
        mapa[fuente.nombre] = fuente
    return mapa


def elegir(nombres=None, incluir_opcionales: bool = False, extra=()) -> tuple:
    """Qué fuentes bajar en esta corrida.

    Sin argumentos devuelve las que no son opcionales. Un nombre que no
    existe se avisa y se ignora: cortar la actualización entera por un typo
    en el config deja las listas viejas puestas, que es peor.
    """
    disponibles = dict(POR_NOMBRE)
    for fuente in extra:
        disponibles[fuente.nombre] = fuente
    if nombres:
        elegidas = []
        for nombre in nombres:
            fuente = disponibles.get(nombre)
            if fuente is None:
                print(f"[Secure-Intel] no conozco la fuente '{nombre}', la ignoro")
                continue
            elegidas.append(fuente)
        return tuple(elegidas)
    # Las propias siempre entran: si alguien las agregó, es porque las quiere.
    del disponibles
    base = tuple(f for f in FUENTES if incluir_opcionales or not f.opcional)
    return base + tuple(extra)
