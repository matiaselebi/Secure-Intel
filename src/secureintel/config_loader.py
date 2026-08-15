"""Configuración de Secure-Intel.

No hay secretos acá: todas las fuentes son públicas y ninguna pide clave. Es
la única pieza de la suite que no necesita un `.env`, y conviene que quede
dicho para que nadie busque uno que no existe.
"""

from dataclasses import dataclass, field
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


@dataclass
class BaseConfig:
    ruta: str = "data/intel.db"


@dataclass
class FuentesConfig:
    # Vacío = todas las que no son opcionales. Con nombres, solo esas.
    solo: list = field(default_factory=list)
    # StevenBlack (publicidad y rastreadores) es grande y mucha gente ya lo
    # tiene cubierto con un bloqueador en el navegador, así que no se baja si
    # no lo pedís.
    incluir_opcionales: bool = False
    # Cada cuánto se vuelve a bajar una fuente que ya salió bien. Los feeds de
    # amenazas se actualizan varias veces por día; bajarlos cada media hora es
    # gastar ancho de banda de un servicio gratuito sin ganar nada.
    horas_entre_bajadas: float = 6
    # Fuentes que agrega quien usa la herramienta. Cada una es un mapa con
    # nombre, url, formato (hostfile/urls/lineas), tipo (dominio/ip/rango) y
    # categoria. Lo que esté mal se avisa y se saltea: un typo en una fuente
    # tuya no puede dejar sin bajar a las seis del código.
    propias: list = field(default_factory=list)
    # Carpeta donde dejar listas propias como archivos de texto. El nombre
    # del archivo dice qué contiene: ip_..., dominio_... o rango_...
    carpeta_propias: str = "data/propias"


@dataclass
class ExportarConfig:
    """Escribir los archivos de texto que SecureProxy y SecureDNS ya leían.

    Es lo que permite que la migración no toque el motor de filtrado de
    ninguno de los dos. Las rutas vacías se buscan solas entre las carpetas
    hermanas al cargar el config.
    """

    habilitado: bool = True
    proxy: str = ""
    dns: str = ""


@dataclass
class DashboardConfig:
    host: str = "127.0.0.1"
    # 8893 para no chocar con el resto: 8888/8889 SecureProxy, 8890 SecureDNS,
    # 8891 SecureVPN, 8892 SecureHIPS, 8899 SecureCenter. Hay un test.
    port: int = 8893
    # Cada cuántas horas vuelve a bajar solo, mientras el proceso está vivo.
    horas_entre_actualizaciones: float = 6
    # Si intenta actualizar apenas arranca. Respeta el intervalo mínimo, así
    # que prender y apagar el núcleo cinco veces en una tarde no baja seis
    # feeds cinco veces de un servicio gratuito.
    actualizar_al_arrancar: bool = True


@dataclass
class Config:
    base: BaseConfig = field(default_factory=BaseConfig)
    fuentes: FuentesConfig = field(default_factory=FuentesConfig)
    exportar: ExportarConfig = field(default_factory=ExportarConfig)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)

    def resolve_path(self, relativo: str) -> Path:
        ruta = Path(relativo)
        return ruta if ruta.is_absolute() else PROJECT_ROOT / ruta


# Cómo se llama cada proyecto hermano. Igual que en SecureCenter y SecureHIPS:
# si están clonados al lado, no hay que configurar ninguna ruta.
HERMANOS = {
    "proxy": ("secure-proxy", "SecureProxy", "secureproxy"),
    "dns": ("secure-dns", "SecureDNS", "securedns"),
}


def buscar_hermano(clave: str, raiz=None) -> str:
    raiz = Path(raiz) if raiz else PROJECT_ROOT.parent
    for nombre in HERMANOS.get(clave, ()):
        candidata = raiz / nombre
        if (candidata / "data").exists():
            return str(candidata)
    return ""


def _seccion(datos: dict, nombre: str, destino) -> None:
    valores = datos.get(nombre)
    if not isinstance(valores, dict):
        return
    for clave, valor in valores.items():
        if not hasattr(destino, clave):
            print(f"[Secure-Intel] config.yaml: '{nombre}.{clave}' no existe, se ignora")
            continue
        setattr(destino, clave, valor)


def load_config(config_path: str | None = None) -> Config:
    if config_path is None:
        config_path = str(PROJECT_ROOT / "config" / "config.yaml")
    cfg = Config()
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            datos = yaml.safe_load(f) or {}
    except FileNotFoundError:
        print(f"[Secure-Intel] no encontré {config_path}, uso los valores por defecto")
        datos = {}
    except yaml.YAMLError as exc:
        print(f"[Secure-Intel] el config.yaml está mal escrito ({exc}); uso los defaults")
        datos = {}

    if isinstance(datos, dict):
        _seccion(datos, "base", cfg.base)
        _seccion(datos, "fuentes", cfg.fuentes)
        _seccion(datos, "exportar", cfg.exportar)
        _seccion(datos, "dashboard", cfg.dashboard)

    for clave in ("proxy", "dns"):
        if not getattr(cfg.exportar, clave):
            setattr(cfg.exportar, clave, buscar_hermano(clave))
    return cfg
