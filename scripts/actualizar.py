#!/usr/bin/env python3
"""Línea de comandos: baja todos los feeds y actualiza `data/intel.db`.

Es el ÚNICO programa de toda la suite que escribe en esa base. Los demás la
leen en solo lectura. La lógica está en `secureintel/actualizador.py`, para
que SecureProxy y SecureDNS puedan llamarla sin copiar nada.

    python scripts/actualizar.py            # respeta el intervalo mínimo
    python scripts/actualizar.py --forzar   # baja todo igual
    python scripts/actualizar.py --solo URLhaus OpenPhish
"""

import argparse
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from secureintel.actualizador import actualizar  # noqa: E402
from secureintel.config_loader import load_config  # noqa: E402

def main() -> int:
    parser = argparse.ArgumentParser(description="Actualiza la base de Secure-Intel")
    parser.add_argument("--forzar", action="store_true",
                        help="baja todo aunque esté fresco")
    parser.add_argument("--solo", nargs="*", default=None,
                        help="nombres de fuentes a bajar (ej: URLhaus OpenPhish)")
    args = parser.parse_args()

    cfg = load_config()
    arranque = time.time()
    resumen = actualizar(cfg, forzar=args.forzar, solo=args.solo)
    fallaron = [n for n, d in resumen.items() if not d.get("ok")]
    print("=" * 60)
    print(f"  fuentes bajadas : {len(resumen) - len(fallaron)} de {len(resumen)}")
    if fallaron:
        print(f"  con problemas   : {', '.join(fallaron)}")
        print("  (se dejaron los datos anteriores, no se borró nada)")
    print(f"  tardó           : {time.time() - arranque:.1f} s")
    print("=" * 60)
    # Que falle una fuente no es que falló la actualización: las otras cinco
    # se guardaron. Solo devuelve error si no se pudo guardar ninguna.
    return 0 if len(fallaron) < len(resumen) or not resumen else 1


if __name__ == "__main__":
    raise SystemExit(main())
