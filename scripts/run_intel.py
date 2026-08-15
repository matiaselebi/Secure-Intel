"""Arranca Secure-Intel: el panel y la actualización periódica.

Secure-Intel no está en el camino de ninguna conexión: baja archivos y los
deja disponibles. Por eso el proceso hace dos cosas nada más, y las dos son
tranquilas: servir la pantalla que dice cómo vienen los feeds, y volver a
bajarlos cada tantas horas.

Que esté apagado NO deja a nadie sin protección. Los datos que bajó siguen en
la base y en los archivos exportados, y las otras herramientas los leen igual.
Lo único que se pierde estando apagado es que los datos se pongan al día
solos, y eso es justamente lo que el panel hace visible.
"""

import signal
import sys
import threading
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from secureintel.actualizador import actualizar  # noqa: E402
from secureintel.config_loader import load_config  # noqa: E402
from secureintel.dashboard import build_dashboard_server  # noqa: E402


def main() -> int:
    cfg = load_config()
    ruta_db = cfg.resolve_path(cfg.base.ruta)
    detener = threading.Event()
    corriendo = threading.Lock()

    def actualizar_ahora(forzar: bool = True) -> None:
        """Una sola actualización a la vez.

        El botón del panel se puede apretar varias veces mientras baja, y dos
        actualizaciones simultáneas escribirían la misma tabla al mismo tiempo.
        `acquire(blocking=False)` hace que la segunda simplemente no arranque.
        El actualizador suma además un candado entre procesos para cubrir a
        SecureProxy y al comando manual.
        """
        if not corriendo.acquire(blocking=False):
            print("[Secure-Intel] ya hay una actualización corriendo, no arranco otra")
            return
        try:
            actualizar(cfg, forzar=forzar)
        except Exception as exc:  # noqa: BLE001
            # Que explote una actualización no puede matar el proceso: el panel
            # tiene que seguir en pie para poder MOSTRAR que falló.
            print(f"[Secure-Intel] la actualización falló: {exc}")
        finally:
            corriendo.release()

    print("=" * 60)
    print("  Secure-Intel - de dónde salen los feeds de toda la suite")
    print("=" * 60)
    print(f"  base              : {ruta_db}")
    print(f"  cada              : {cfg.dashboard.horas_entre_actualizaciones} h")
    if cfg.exportar.habilitado:
        destinos = [n for n in ("proxy", "dns") if getattr(cfg.exportar, n)]
        print("  exporta a         : " + (", ".join(destinos) or "nadie (no los encontré)"))
    else:
        print("  exporta a         : nadie (exportar.habilitado en false)")

    servidor = build_dashboard_server(
        cfg.dashboard.host, cfg.dashboard.port, str(ruta_db),
        actualizar_ahora=actualizar_ahora, apagar=detener.set,
    )
    threading.Thread(target=servidor.serve_forever, daemon=True).start()
    print(f"  panel             : http://{cfg.dashboard.host}:{cfg.dashboard.port}/")
    print("  ATENCIÓN: que esto esté apagado no deja a nadie sin protección.")
    print("  Los datos ya bajados se leen igual. Lo que se pierde es que se")
    print("  pongan al día solos.")
    print("=" * 60)

    if cfg.dashboard.actualizar_al_arrancar:
        # `forzar=False`: respeta el intervalo mínimo. Prender y apagar el
        # núcleo cinco veces en una tarde no tiene que bajar seis feeds cinco
        # veces de un servicio gratuito.
        threading.Thread(target=actualizar_ahora, args=(False,), daemon=True).start()

    def por_señal(_s, _f):
        detener.set()

    for nombre in ("SIGINT", "SIGTERM"):
        if hasattr(signal, nombre):
            try:
                signal.signal(getattr(signal, nombre), por_señal)
            except (ValueError, OSError):
                pass

    espera = max(1, int(cfg.dashboard.horas_entre_actualizaciones * 3600))
    proxima = time.time() + espera
    try:
        while not detener.wait(1.0):
            if time.time() >= proxima:
                proxima = time.time() + espera
                threading.Thread(target=actualizar_ahora, args=(False,), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        print("\n[Secure-Intel] cerrando...")
        servidor.shutdown()
        time.sleep(0.2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
