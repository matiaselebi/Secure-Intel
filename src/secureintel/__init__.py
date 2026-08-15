"""Secure-Intel: una sola copia de los feeds de amenazas para toda la suite.

La lectura sigue siendo una librería. `scripts/run_intel.py` suma el proceso
opcional que actualiza los feeds y muestra su salud en el panel local.

Uso normal desde otro proyecto:

    from secureintel import Intel
    intel = Intel()                      # busca data/intel.db solo
    if intel.dominio("ejemplo.com"):
        ...                              # figura en alguna lista
"""

from .base import Intel, buscar_base

__all__ = ["Intel", "buscar_base"]
