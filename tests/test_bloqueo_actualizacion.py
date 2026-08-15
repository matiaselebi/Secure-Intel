import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from secureintel.actualizador import bloqueo_de_actualizacion  # noqa: E402


def test_solo_un_proceso_puede_actualizar_la_misma_base(tmp_path):
    candado = tmp_path / "intel.db.update.lock"

    with bloqueo_de_actualizacion(candado) as primero:
        assert primero
        with bloqueo_de_actualizacion(candado) as segundo:
            assert not segundo

    with bloqueo_de_actualizacion(candado) as despues:
        assert despues, "el candado se libera al terminar"
