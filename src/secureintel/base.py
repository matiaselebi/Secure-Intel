"""La base compartida: una sola copia de los feeds, leída por todos.

POR QUÉ SQLITE Y NO SEIS ARCHIVOS DE TEXTO

Los archivos de texto funcionaban, y de hecho es lo que hay hoy. El problema
no es leerlos, es que cada proyecto tiene su copia y nadie sabe de dónde salió
cada línea. Con una tabla, tres preguntas que antes no se podían contestar se
contestan solas: **de qué fuente** vino un indicador, **cuándo** se vio por
última vez, y **si dos fuentes coinciden** (que es lo que separa "está en una
lista" de "está en tres").

Y una cuarta, que es la que más importa para los rangos: buscar si una IP cae
adentro de alguno de los 3.000 rangos de FireHOL, con un archivo de texto, es
recorrerlos todos. Guardando el rango como dos enteros y un índice, es una
consulta.

CÓMO SE ESCRIBE Y CÓMO SE LEE

Escribe UNO solo: `scripts/actualizar.py`. Leen todos, y leen en `mode=ro`,
que es una garantía del driver y no una promesa nuestra: con esa URI, SQLite
no deja escribir aunque el código tuviera un bug. Ver
[ADR 0002](../../docs/adr/0002-sqlite-y-no-archivos-de-texto.md).

El reemplazo de una fuente es atómico: se borra lo suyo y se inserta lo nuevo
dentro de una transacción. Si el proceso muere en el medio, la fuente queda
como estaba. Nunca a medias, que sería lo peor: media lista de malware
bloqueando y el panel diciendo que está entera.
"""

import ipaddress
import sqlite3
import time
from pathlib import Path

ESQUEMA = """
CREATE TABLE IF NOT EXISTS indicadores (
    valor     TEXT NOT NULL,
    tipo      TEXT NOT NULL,
    categoria TEXT NOT NULL,
    fuente    TEXT NOT NULL,
    visto     REAL NOT NULL,          -- última vez que apareció en el feed
    primero   REAL NOT NULL DEFAULT 0, -- primera vez que la vimos acá
    PRIMARY KEY (valor, fuente)
) WITHOUT ROWID;

-- Los rangos se guardan ADEMÁS como dos enteros. Sin esto, preguntar si una
-- IP cae en alguno de los miles de rangos de FireHOL es recorrerlos todos.
CREATE TABLE IF NOT EXISTS rangos (
    inicio    INTEGER NOT NULL,
    fin       INTEGER NOT NULL,
    version   INTEGER NOT NULL,
    texto     TEXT NOT NULL,
    categoria TEXT NOT NULL,
    fuente    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fuentes (
    nombre  TEXT PRIMARY KEY,
    ultima  REAL NOT NULL,
    ok      INTEGER NOT NULL,
    total   INTEGER NOT NULL,
    error   TEXT NOT NULL DEFAULT ''
);

-- Cada intento de actualización, salga bien o mal. Es la auditoría de qué
-- inteligencia estaba usando la suite en cada momento, y lo único que
-- permite contestar "¿desde cuándo viene fallando esto?".
CREATE TABLE IF NOT EXISTS actualizaciones (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    fuente   TEXT NOT NULL,
    ok       INTEGER NOT NULL,
    antes    INTEGER NOT NULL DEFAULT 0,
    despues  INTEGER NOT NULL DEFAULT 0,
    bytes    INTEGER NOT NULL DEFAULT 0,
    segundos REAL NOT NULL DEFAULT 0,
    cambio   INTEGER NOT NULL DEFAULT 0,   -- ¿cambió el contenido?
    error    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_act ON actualizaciones (ts DESC);

CREATE INDEX IF NOT EXISTS idx_ind_tipo ON indicadores (tipo, valor);
CREATE INDEX IF NOT EXISTS idx_rangos ON rangos (version, inicio);
"""


def _entero(ip: str) -> tuple[int, int]:
    """(versión, valor numérico) de una IP. Sirve para comparar contra rangos."""
    dato = ipaddress.ip_address(ip)
    return dato.version, int(dato)


def dominios_padre(dominio: str) -> list[str]:
    """`a.b.ejemplo.com` -> [a.b.ejemplo.com, b.ejemplo.com, ejemplo.com].

    Los feeds publican el dominio del sitio, no cada subdominio que se le
    ocurra a quien lo administra. Sin esto, `login.ejemplo.com` no matchea
    aunque `ejemplo.com` esté en la lista, que es el caso normal en phishing.
    No se llega hasta el TLD suelto: bloquear `com` sería catastrófico.
    """
    partes = (dominio or "").strip().lower().strip(".").split(".")
    return [".".join(partes[i:]) for i in range(len(partes) - 1)]


# Los tres estados de una fuente. Tres y no dos, porque "vieja" y "rota" son
# problemas distintos: una se arregla sola en la próxima vuelta y la otra no.
FRESCA, VIEJA, CRITICA = "fresca", "vieja", "critica"


def clasificar(dato: dict, fuente=None) -> dict:
    """En qué estado está una fuente, y por qué.

    Los umbrales salen de la fuente y no son uno solo para todas: URLhaus
    publica varias veces por día y a las 24 horas ya es una anomalía; la base
    de GeoIP se publica una vez por mes y a los 30 días está perfecta. Con un
    umbral único, o marcás GeoIP en rojo siempre, o dejás pasar un URLhaus
    congelado hace una semana.
    """
    from .fuentes import POR_NOMBRE

    fuente = fuente or POR_NOMBRE.get(dato.get("nombre", ""))
    aviso = getattr(fuente, "aviso_horas", 12)
    critico = getattr(fuente, "critico_horas", 24)
    limite_congelado = getattr(fuente, "congelado_horas", 72)
    vigilar_cambios = getattr(fuente, "vigilar_cambios", True)

    horas = dato.get("hace_horas") or 0
    congelado = dato.get("congelado_horas")

    if not dato.get("ok"):
        fallas = dato.get("fallas_seguidas") or 1
        return {"salud": CRITICA,
                "por_que": f"la última bajada falló ({fallas} seguida(s))"}
    if horas >= critico:
        return {"salud": CRITICA,
                "por_que": f"sin actualizarse hace {horas:.0f} h"}
    if vigilar_cambios and congelado is not None and congelado >= limite_congelado:
        # El caso que antes no se veía: se baja perfecto y trae siempre lo
        # mismo. La fecha de descarga dice "hace 14 minutos" y la inteligencia
        # está congelada.
        return {"salud": CRITICA,
                "por_que": (f"se baja bien pero su contenido no cambia hace "
                            f"{congelado / 24:.0f} día(s)")}
    if horas >= aviso:
        return {"salud": VIEJA, "por_que": f"hace {horas:.0f} h que no baja"}
    if (not vigilar_cambios and congelado is not None
            and congelado >= limite_congelado):
        return {"salud": FRESCA,
                "por_que": "sin novedades; la descarga responde correctamente"}
    if vigilar_cambios and congelado is not None and congelado >= limite_congelado / 2:
        return {"salud": VIEJA,
                "por_que": (f"su contenido no cambia hace "
                            f"{congelado / 24:.0f} día(s)")}
    return {"salud": FRESCA, "por_que": ""}


class BaseIntel:
    """Escritura. La usa solo `scripts/actualizar.py`."""

    def __init__(self, ruta: str):
        self.ruta = str(ruta)
        Path(self.ruta).parent.mkdir(parents=True, exist_ok=True)
        self._con = sqlite3.connect(self.ruta)
        self._con.row_factory = sqlite3.Row
        # WAL: los otros proyectos leen esta base mientras se actualiza. Sin
        # esto, una actualización de tres minutos les devuelve "database is
        # locked" justo cuando están decidiendo si bloquear una conexión.
        self._con.execute("PRAGMA journal_mode=WAL")
        self._con.executescript(ESQUEMA)
        self._migrar()
        self._con.commit()

    def _migrar(self) -> None:
        """Columnas que aparecieron después, sin perder lo que ya había.

        El CREATE TABLE lleva IF NOT EXISTS, así que sobre una base vieja no
        hace nada y las consultas que piden `huella` fallarían con "no such
        column". Borrar la base y empezar de cero sería tirar el historial,
        que es justo lo que se quiere conservar.
        """
        existentes_ind = {f[1] for f in
                          self._con.execute("PRAGMA table_info(indicadores)").fetchall()}
        if "primero" not in existentes_ind:
            self._con.execute("ALTER TABLE indicadores ADD COLUMN primero REAL DEFAULT 0")
        nuevas = (("huella", "TEXT DEFAULT ''"),
                  ("cambio_contenido", "REAL DEFAULT 0"),
                  ("bytes", "INTEGER DEFAULT 0"),
                  ("segundos", "REAL DEFAULT 0"),
                  ("fallas_seguidas", "INTEGER DEFAULT 0"))
        existentes = {f[1] for f in
                      self._con.execute("PRAGMA table_info(fuentes)").fetchall()}
        for columna, tipo in nuevas:
            if columna not in existentes:
                self._con.execute(f"ALTER TABLE fuentes ADD COLUMN {columna} {tipo}")

    def reemplazar(self, fuente, entradas: set) -> int:
        """Cambia TODO lo de una fuente por lo nuevo, en una transacción.

        Borrar e insertar en dos pasos sueltos deja una ventana en la que la
        fuente no tiene nada. En esa ventana, otra herramienta que consulte
        recibe "no está en ninguna lista" para un dominio de malware.
        """
        ahora = time.time()
        con = self._con
        try:
            con.execute("BEGIN IMMEDIATE")
            # Cuándo vimos POR PRIMERA VEZ cada indicador, antes de borrar.
            # Sin esto, "primera aparición" se resetearía en cada
            # actualización y el dato más útil para investigar (¿esto es
            # nuevo o lo venimos viendo hace un mes?) valdría siempre "hoy".
            previos = {
                fila[0]: fila[1] for fila in con.execute(
                    "SELECT valor, primero FROM indicadores WHERE fuente = ?",
                    (fuente.nombre,))
            }
            con.execute("DELETE FROM indicadores WHERE fuente = ?", (fuente.nombre,))
            con.execute("DELETE FROM rangos WHERE fuente = ?", (fuente.nombre,))
            con.executemany(
                "INSERT OR REPLACE INTO indicadores VALUES (?,?,?,?,?,?)",
                [(v, fuente.tipo, fuente.categoria, fuente.nombre, ahora,
                  previos.get(v) or ahora)
                 for v in entradas],
            )
            if fuente.tipo == "rango":
                filas = []
                for texto in entradas:
                    try:
                        red = ipaddress.ip_network(texto, strict=False)
                    except ValueError:
                        continue
                    filas.append((int(red.network_address), int(red.broadcast_address),
                                  red.version, texto, fuente.categoria, fuente.nombre))
                con.executemany("INSERT INTO rangos VALUES (?,?,?,?,?,?)", filas)
            con.commit()
        except BaseException:
            con.rollback()
            raise
        return len(entradas)

    def anotar(self, nombre: str, ok: bool, total: int, error: str = "",
               huella: str = "", bytes_: int = 0, segundos: float = 0,
               ahora: float | None = None) -> dict:
        """Registra cómo salió la actualización y si el contenido cambió.

        Se anota también cuando falla, y ese es el punto: una fuente que hace
        tres semanas que no actualiza tiene que poder verse.

        Lo nuevo es `huella`, el hash del archivo crudo. Con eso se separan
        dos cosas que parecían la misma: "se bajó" y "trajo algo distinto".
        Un feed que contesta 200 y devuelve los mismos bytes hace diez días
        figuraba como recién actualizado, y la inteligencia estaba congelada.
        """
        ahora = time.time() if ahora is None else ahora
        previo = self._con.execute(
            "SELECT huella, cambio_contenido, total, fallas_seguidas "
            "FROM fuentes WHERE nombre = ?", (nombre,)).fetchone()
        antes = int(previo["total"]) if previo else 0
        huella_previa = (previo["huella"] if previo else "") or ""
        cambio_previo = (previo["cambio_contenido"] if previo else 0) or 0
        fallas = (previo["fallas_seguidas"] if previo else 0) or 0

        cambio = bool(ok and huella and huella != huella_previa)
        # Si no cambió, se conserva la fecha del último cambio REAL. Pisarla
        # con la de ahora borraría exactamente el dato que hace falta para
        # decir "esto no cambia hace ocho días".
        cuando_cambio = ahora if cambio else (cambio_previo or (ahora if ok else 0))
        fallas = 0 if ok else fallas + 1

        self._con.execute(
            "INSERT OR REPLACE INTO fuentes (nombre, ultima, ok, total, error, "
            "huella, cambio_contenido, bytes, segundos, fallas_seguidas) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (nombre, ahora, 1 if ok else 0, int(total), error or "",
             huella or huella_previa, cuando_cambio, int(bytes_),
             float(segundos), fallas),
        )
        self._con.execute(
            "INSERT INTO actualizaciones (ts, fuente, ok, antes, despues, "
            "bytes, segundos, cambio, error) VALUES (?,?,?,?,?,?,?,?,?)",
            (ahora, nombre, 1 if ok else 0, antes, int(total), int(bytes_),
             float(segundos), 1 if cambio else 0, error or ""),
        )
        # El historial no crece para siempre: seis feeds cada seis horas son
        # unas 7.000 filas al año, pero un intervalo corto lo multiplica.
        self._con.execute(
            "DELETE FROM actualizaciones WHERE id NOT IN "
            "(SELECT id FROM actualizaciones ORDER BY ts DESC LIMIT 2000)")
        self._con.commit()
        return {"cambio": cambio, "antes": antes, "despues": int(total)}

    def cuantas_tiene(self, nombre: str) -> int:
        fila = self._con.execute(
            "SELECT COUNT(*) AS n FROM indicadores WHERE fuente = ?", (nombre,),
        ).fetchone()
        return int(fila["n"]) if fila else 0

    def close(self) -> None:
        self._con.close()


class Intel:
    """Lectura, en SOLO LECTURA de verdad.

    Esta es la clase que usan SecureProxy, SecureDNS y SecureHIPS. La conexión
    se abre con `mode=ro`, así que aunque alguien escribiera un INSERT por
    error, SQLite lo rechaza. Es la misma decisión que ya usa SecureHIPS para
    leer las bases de sus hermanos.

    Si la base no existe, la clase se construye igual y todo contesta "no sé".
    Que falte Secure-Intel no puede romper a los que lo usan: cada uno tiene
    que poder seguir con sus propias listas manuales.
    """

    def __init__(self, ruta: str | None = None, raiz=None):
        self.ruta = str(ruta) if ruta else str(buscar_base(raiz))
        self._con = None
        if self.ruta and Path(self.ruta).exists():
            try:
                self._con = sqlite3.connect(
                    f"file:{self.ruta}?mode=ro", uri=True, check_same_thread=False)
                self._con.row_factory = sqlite3.Row
            except sqlite3.Error:
                self._con = None

    def disponible(self) -> bool:
        return self._con is not None

    # ------------------------------------------------------------ consultas

    def dominio(self, nombre: str) -> list[dict]:
        """Todo lo que se sabe de un dominio. Lista vacía = no figura.

        Devuelve una lista y no un solo resultado a propósito: que un dominio
        esté en URLhaus Y en OpenPhish es más información que estar en una
        sola, y quien consulta tiene que poder verlo.
        """
        if self._con is None:
            return []
        candidatos = dominios_padre(nombre)
        if not candidatos:
            return []
        marcas = ",".join("?" * len(candidatos))
        filas = self._con.execute(
            f"SELECT * FROM indicadores WHERE tipo = 'dominio' AND valor IN ({marcas})",
            candidatos,
        ).fetchall()
        return [dict(f) for f in filas]

    def ip(self, direccion: str) -> list[dict]:
        """Lo que se sabe de una IP: por coincidencia exacta y por rango."""
        if self._con is None:
            return []
        try:
            version, valor = _entero(direccion)
        except ValueError:
            return []
        filas = self._con.execute(
            "SELECT * FROM indicadores WHERE tipo = 'ip' AND valor = ?",
            (direccion,),
        ).fetchall()
        salida = [dict(f) for f in filas]
        for fila in self._con.execute(
            "SELECT * FROM rangos WHERE version = ? AND inicio <= ? AND fin >= ?",
            (version, valor, valor),
        ).fetchall():
            salida.append({"valor": fila["texto"], "tipo": "rango",
                           "categoria": fila["categoria"], "fuente": fila["fuente"]})
        return salida

    def es_tor(self, direccion: str) -> bool:
        """Un caso aparte, porque no es un veredicto.

        Que una IP sea un nodo de salida de TOR no la hace maliciosa. Es
        información, y quien la use decide qué hacer con ella. Por eso tiene
        su propia pregunta en vez de venir mezclada con el resto.
        """
        return any(d["categoria"] == "tor" for d in self.ip(direccion))

    def estado(self, ahora: float | None = None) -> list[dict]:
        """Cómo salió la última actualización de cada fuente, y qué tan viejo
        es su contenido.

        Hace visibles los DOS modos de falla silenciosos que tiene una
        herramienta con feeds:

        1. Que hace días que no se puede bajar. Se ve en `hace_horas`.
        2. Que se baja perfecto y trae siempre lo mismo. Eso NO se ve en la
           fecha de descarga (dice "hace 14 minutos") y es lo que destapa
           `congelado_horas`.
        """
        if self._con is None:
            return []
        ahora = time.time() if ahora is None else ahora
        filas = self._con.execute(
            "SELECT * FROM fuentes ORDER BY nombre").fetchall()
        salida = []
        for fila in filas:
            dato = dict(fila)
            dato["ok"] = bool(dato["ok"])
            dato["hace_horas"] = round((ahora - dato["ultima"]) / 3600, 1)
            cambio = dato.get("cambio_contenido") or 0
            dato["congelado_horas"] = (round((ahora - cambio) / 3600, 1)
                                       if cambio else None)
            dato.update(clasificar(dato))
            salida.append(dato)
        return salida

    def historial(self, limite: int = 40) -> list[dict]:
        """Los últimos intentos de actualización, salgan bien o mal.

        Contesta lo que el estado actual no puede: desde cuándo viene fallando
        algo, y si el feed viene creciendo o encogiendo de a poco.
        """
        if self._con is None:
            return []
        filas = self._con.execute(
            "SELECT * FROM actualizaciones ORDER BY ts DESC LIMIT ?",
            (int(limite),)).fetchall()
        salida = []
        for fila in filas:
            dato = dict(fila)
            dato["ok"] = bool(dato["ok"])
            dato["cambio"] = bool(dato["cambio"])
            dato["diferencia"] = int(dato["despues"]) - int(dato["antes"])
            salida.append(dato)
        return salida

    def buscar(self, texto: str) -> dict:
        """Todo lo que se sabe de un dominio, una IP o un rango.

        El tipo se detecta solo. Preguntar "¿esto es una IP o un dominio?"
        antes de buscar sería pedirle al que investiga que clasifique lo que
        justamente vino a averiguar, y encima una IP y un dominio se buscan de
        formas distintas (una por rango, la otra por sus dominios padre).

        Devuelve siempre la misma forma, con `hallazgos` vacío si no figura.
        Que un indicador NO esté es información: significa que ninguno de los
        seis feeds lo menciona, y eso también hay que poder verlo.
        """
        texto = (texto or "").strip().lower().rstrip(".")
        salida = {"consulta": texto, "tipo": "", "hallazgos": [],
                  "geo": {}, "es_tor": False}
        if not texto:
            return salida

        import ipaddress as _ip

        try:
            _ip.ip_address(texto)
            salida["tipo"] = "ip"
        except ValueError:
            try:
                red = _ip.ip_network(texto, strict=False)
                salida["tipo"] = "rango"
                salida["hallazgos"] = self._rango_exacto(str(red))
                return salida
            except ValueError:
                salida["tipo"] = "dominio"

        if salida["tipo"] == "ip":
            salida["hallazgos"] = self.ip(texto)
            salida["es_tor"] = any(h["categoria"] == "tor" for h in salida["hallazgos"])
            salida["geo"] = self.geoip(texto)
        else:
            salida["hallazgos"] = self.dominio(texto)
        return salida

    def _rango_exacto(self, texto: str) -> list[dict]:
        if self._con is None:
            return []
        filas = self._con.execute(
            "SELECT * FROM indicadores WHERE tipo = 'rango' AND valor = ?",
            (texto,)).fetchall()
        return [dict(f) for f in filas]

    def geoip(self, ip: str) -> dict:
        """País y proveedor de una IP, desde la base que baja este mismo
        proyecto.

        Vive acá y no en cada herramienta a propósito: es el mismo dato que
        antes bajaban SecureProxy y SecureDNS por separado. Si la base no
        está, devuelve un diccionario vacío y el panel simplemente no muestra
        esa fila.
        """
        base = Path(self.ruta).parent / "geoip.db"
        if not base.exists():
            return {}
        try:
            valor = int(ipaddress.ip_address(ip))
        except ValueError:
            return {}
        try:
            con = sqlite3.connect(f"file:{base}?mode=ro", uri=True, timeout=1.0)
            fila = con.execute(
                "SELECT pais, asn, proveedor FROM rangos "
                "WHERE inicio <= ? AND fin >= ? LIMIT 1", (valor, valor)).fetchone()
            con.close()
        except sqlite3.Error:
            return {}
        if not fila:
            return {}
        return {"pais": fila[0], "asn": fila[1], "proveedor": fila[2]}

    def por_fuente(self, nombre: str, limite: int = 200,
                   contiene: str = "") -> list[dict]:
        """Los indicadores de una fuente, para poder navegarlos.

        Con un tope y un filtro de texto: URLhaus tiene cuarenta mil entradas
        y volcarlas todas en una página la haría inusable.
        """
        if self._con is None:
            return []
        if contiene:
            filas = self._con.execute(
                "SELECT * FROM indicadores WHERE fuente = ? AND valor LIKE ? "
                "ORDER BY visto DESC, valor LIMIT ?",
                (nombre, f"%{contiene.strip().lower()}%", int(limite))).fetchall()
        else:
            filas = self._con.execute(
                "SELECT * FROM indicadores WHERE fuente = ? "
                "ORDER BY visto DESC, valor LIMIT ?", (nombre, int(limite))).fetchall()
        return [dict(f) for f in filas]

    def cuantos_por_fuente(self) -> dict:
        if self._con is None:
            return {}
        return {f[0]: int(f[1]) for f in self._con.execute(
            "SELECT fuente, COUNT(*) FROM indicadores GROUP BY fuente")}

    def valores(self, tipo: str, categoria: str | None = None) -> set[str]:
        """Todos los indicadores de un tipo. Para exportar a un archivo.

        Existe para la migración: SecureProxy y SecureDNS siguen leyendo sus
        archivos de texto, y lo único que cambia es que ahora esos archivos se
        generan desde acá en vez de bajarse por duplicado.
        """
        if self._con is None:
            return set()
        if categoria:
            filas = self._con.execute(
                "SELECT valor FROM indicadores WHERE tipo = ? AND categoria = ?",
                (tipo, categoria),
            ).fetchall()
        else:
            filas = self._con.execute(
                "SELECT valor FROM indicadores WHERE tipo = ?", (tipo,),
            ).fetchall()
        return {f["valor"] for f in filas}

    def close(self) -> None:
        if self._con is not None:
            self._con.close()
            self._con = None


# Nombres de carpeta donde puede estar instalado este proyecto. Se buscan
# entre las carpetas hermanas, igual que hace SecureHIPS con la base de GeoIP
# y SecureCenter con los proyectos: nadie tiene que configurar una ruta si
# todo está clonado al lado.
CARPETAS = ("secure-intel", "Secure-Intel", "secureintel")


def buscar_base(raiz=None) -> str:
    """Encuentra `data/intel.db` sin que nadie configure una ruta."""
    if raiz is None:
        raiz = Path(__file__).resolve().parent.parent.parent.parent
    raiz = Path(raiz)
    for nombre in CARPETAS:
        candidata = raiz / nombre / "data" / "intel.db"
        if candidata.exists():
            return str(candidata)
    propia = Path(__file__).resolve().parent.parent.parent / "data" / "intel.db"
    return str(propia)
