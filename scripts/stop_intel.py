"""Apaga Secure-Intel de forma ordenada.

Se apaga por HTTP y no matando el proceso. Acá el motivo no es el firewall
(Secure-Intel no toca ninguna regla) sino la base: si justo está en el medio
de una actualización, el apagado ordenado la deja terminar la transacción en
curso. Un `taskkill` en el momento equivocado deja el WAL a medias y la
próxima lectura tiene que recuperarlo.

Lo usa SecureCenter para detener el servicio, y también el menú del .bat.
"""

import sys
import urllib.error
import urllib.request
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from secureintel.config_loader import load_config  # noqa: E402

# Abridor que va DIRECTO, sin pasar por el proxy del sistema. Con el núcleo
# encendido, el proxy del sistema es SecureProxy, y urllib respeta esa
# configuración: pedirle a 127.0.0.1 pasaría por el proxy, que no sabe
# reenviar a localhost. Es el mismo problema que ya tuvo SecureCenter.
_DIRECTO = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def main() -> int:
    cfg = load_config()
    url = f"http://{cfg.dashboard.host}:{cfg.dashboard.port}/apagar"
    pedido = urllib.request.Request(url, data=b"", method="POST")
    try:
        with _DIRECTO.open(pedido, timeout=10) as respuesta:
            respuesta.read(200)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"[Secure-Intel] no estaba corriendo, o no contestó: {exc}")
        return 0
    print("[Secure-Intel] apagado ordenado pedido")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
