"""El panel de Secure-Intel: qué feed actualizó, cuándo, y cuál falló.

POR QUÉ AHORA SÍ TIENE PANEL

El [ADR 0001](../../docs/adr/0001-una-libreria-no-un-servicio.md) decía que
esto era una librería sin panel, y el argumento era que no tenía estado que
mirar. Estaba mal, y el [ADR 0004](../../docs/adr/0004-que-si-tiene-estado-para-mirar.md)
lo corrige: sí tiene estado, y es justamente el más peligroso de toda la
suite. Un feed que hace tres semanas que no actualiza se parece muchísimo a un
feed que anda. Las listas siguen ahí, los bloqueos siguen funcionando, y todo
el resto del stack sigue diciendo que está protegido con datos viejos.

Eso no se ve desde ningún lado si no hay una pantalla que lo diga.

LAS DEFENSAS SON LAS MISMAS QUE LAS DE LOS DEMÁS

Escucha en localhost, y localhost no quiere decir seguro: cualquier página que
visites le puede mandar pedidos. Se valida el `Host` (contra DNS rebinding),
las acciones usan POST, se rechazan las que vienen de otro origen (CSRF) y
todo lo que sale a la página va escapado. Acá se puede actualizar o apagar;
ninguna web ajena debe poder hacer ninguna de las dos cosas.
"""

import html
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from urllib.parse import quote_plus

from .base import Intel


ESTILOS = """<style>
a{color:#8fb8e8}

body{background:#0f1115;color:#e6e6e6;font-family:Segoe UI,sans-serif;margin:0;padding:2rem}
h1{margin:0 0 .2rem} .sub{color:#8b93a7;margin:0 0 1.5rem}
.caja{background:#161922;border:1px solid #2a2e37;border-radius:10px;padding:1rem 1.2rem;margin-bottom:1.2rem}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:.55rem .4rem;border-bottom:1px solid #2a2e37}
th{color:#8b93a7;font-weight:600;font-size:.85rem}
.num{text-align:right;font-family:Consolas,monospace;padding-right:1.5rem}
.detalle{color:#8b93a7;font-size:.85rem;max-width:32rem}
.chip{padding:.1rem .5rem;border-radius:6px;font-size:.8rem}
.chip.bien{background:#1d3527;color:#7bd88f}
.chip.alerta{background:#3a3320;color:#e3b341}
.chip.mal{background:#3a2020;color:#ff8a8a}
p.bien{color:#7bd88f} p.mal{color:#ff8a8a} p.alerta-txt{color:#e3b341}
a.boton{display:inline-block;background:#1f2430;border:1px solid #2a2e37;color:#e6e6e6;
        padding:.5rem .9rem;border-radius:8px;text-decoration:none;margin-right:.5rem}
.buscador{display:flex;gap:.5rem;margin-bottom:1.2rem}
.buscador input{flex:1;background:#1a1d24;color:#e6e6e6;border:1px solid #2a2e37;
   border-radius:8px;padding:.6rem .8rem;font-size:.95rem}
.buscador button{background:#1f2430;color:#e6e6e6;border:1px solid #2a2e37;
   border-radius:8px;padding:.6rem 1.1rem;cursor:pointer}
.fuentes-grilla{display:flex;gap:.8rem;flex-wrap:wrap}
.fuente-link{display:flex;flex-direction:column;gap:.2rem;background:#1a1d24;
   border:1px solid #2a2e37;border-radius:9px;padding:.7rem 1rem;
   text-decoration:none;color:#e6e6e6;min-width:130px}
.fuente-num{font-size:1.3rem;font-weight:600;font-family:Consolas,monospace}
.aviso{background:#1d2a3a;border:1px solid #2f4a6b;border-radius:8px;padding:.7rem 1rem;margin-bottom:1rem}
</style>"""

def _fecha(ts) -> str:
    """Un epoch como fecha corta, o un guion si no hay nada."""
    from datetime import datetime

    if not ts:
        return "-"
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%d/%m/%Y")
    except (TypeError, ValueError, OSError):
        return "-"

# A partir de cuántas horas una fuente se considera vieja. No es un número
# mágico: los feeds de amenazas se actualizan varias veces por día, así que
# más de un día sin poder bajar ya es una anomalía que hay que ver.
HORAS_PARA_VIEJA = 24


def miles(n: int) -> str:
    """41230 -> «41.230». Con punto, como se escribe en Argentina.

    Existe como función y no como un `.replace(",", ".")` sobre la página
    entera porque eso último convertía las comas de las ORACIONES en puntos:
    «SecureProxy. SecureDNS y SecureHIPS» en vez de «SecureProxy, SecureDNS y
    SecureHIPS». El bug clásico de arreglar el formato en el lugar equivocado.
    """
    return f"{int(n):,}".replace(",", ".")


def hace_cuanto(horas: float) -> str:
    if horas < 1:
        return f"hace {int(horas * 60)} min"
    if horas < 48:
        return f"hace {int(horas)} h"
    return f"hace {int(horas // 24)} días"


class IntelRequestHandler(BaseHTTPRequestHandler):
    ruta_db = ""
    actualizar_ahora = None
    ultimo_intento = 0.0

    protocol_version = "HTTP/1.1"
    server_version = "SecureIntel"

    RUTAS_QUE_CAMBIAN = frozenset({"/actualizar", "/apagar"})
    HOSTS_PERMITIDOS = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})
    apagar = None

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass

    # ------------------------------------------------------- defensas

    def _host_permitido(self) -> bool:
        host = (self.headers.get("Host") or "").strip()
        if not host:
            return True
        if host.startswith("["):
            cierre = host.find("]")
            nombre = host[: cierre + 1] if cierre != -1 else host
        else:
            nombre = host.rpartition(":")[0] or host
        return nombre.lower() in self.HOSTS_PERMITIDOS

    def _origen_confiable(self) -> bool:
        sitio = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sitio and sitio not in ("same-origin", "none"):
            return False
        for cabecera in ("Referer", "Origin"):
            valor = (self.headers.get(cabecera) or "").strip()
            if valor and valor != "null":
                host = urlsplit(valor).hostname
                if host and host.lower() not in ("127.0.0.1", "localhost", "::1"):
                    return False
        return True

    # --------------------------------------------------------- ruteo

    def do_GET(self) -> None:  # noqa: N802
        ruta = urlsplit(self.path).path.rstrip("/") or "/"
        if ruta == "/health":
            self._responder(b"ok", "text/plain; charset=utf-8")
            return
        if not self._host_permitido():
            self.send_error(403, "pedido rechazado por su origen")
            return
        if ruta in self.RUTAS_QUE_CAMBIAN:
            self.send_error(405, "esta acción requiere POST")
            return
        if ruta == "/buscar":
            self._responder(self._pagina(buscar=True).encode("utf-8"),
                            "text/html; charset=utf-8")
            return
        if ruta == "/api/estado":
            self._responder(json.dumps(self._estado(), ensure_ascii=False).encode("utf-8"),
                            "application/json; charset=utf-8")
            return
        self._responder(self._pagina().encode("utf-8"), "text/html; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        ruta = urlsplit(self.path).path.rstrip("/") or "/"
        if ruta not in self.RUTAS_QUE_CAMBIAN:
            self.send_error(404)
            return
        if not self._host_permitido() or not self._origen_confiable():
            self.send_error(403, "pedido rechazado por su origen")
            return
        if ruta == "/actualizar":
            self._handle_actualizar()
        else:
            self._handle_apagar()

    def _responder(self, cuerpo: bytes, tipo: str, codigo: int = 200) -> None:
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(cuerpo)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(cuerpo)
        self.close_connection = True

    def _redirigir(self, aviso: str = "") -> None:
        from urllib.parse import quote

        self.send_response(303)
        self.send_header("Location", "/" if not aviso else f"/?aviso={quote(aviso)}")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    # ------------------------------------------------------- acciones

    def _handle_actualizar(self) -> None:
        if not callable(self.actualizar_ahora):
            self._redirigir("No hay nada que actualizar desde acá.")
            return
        # En un hilo aparte: bajar seis feeds tarda, y dejar el navegador
        # esperando dos minutos hace que parezca colgado y que alguien apriete
        # el botón cinco veces.
        threading.Thread(target=self.actualizar_ahora, daemon=True).start()
        self._redirigir("Bajando los feeds. Recargá en un rato para ver cómo salió.")

    def _handle_apagar(self) -> None:
        self._responder(
            b"<!doctype html><meta charset='utf-8'><body style='background:#0f1115;"
            b"color:#e6e6e6;font-family:sans-serif;padding:2rem'>"
            b"<h1>Secure-Intel apagado</h1><p>Ya pod\xc3\xa9s cerrar esta pesta\xc3\xb1a. "
            b"Los datos que baj\xc3\xb3 siguen en su lugar: las otras herramientas "
            b"los leen igual con esto apagado.</p></body>",
            "text/html; charset=utf-8")
        if callable(self.apagar):
            threading.Thread(
                target=lambda: (time.sleep(0.5), self.apagar()), daemon=True).start()

    # --------------------------------------------------------- datos

    def _bloque_busqueda(self) -> str:
        """El buscador y su resultado. Es la pantalla que hace útil al panel.

        Sin esto, Secure-Intel solo podía contestar "cómo vienen los feeds".
        Con esto contesta la pregunta que uno tiene de verdad cuando algo se
        bloqueó o cuando ve una IP rara en otro panel: **¿qué se sabe de
        esto, y de dónde salió?**
        """
        from urllib.parse import parse_qs, quote

        consulta = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0].strip()
        fuente_pedida = (parse_qs(urlsplit(self.path).query).get("f") or [""])[0].strip()

        caja = (
            f"<form method='get' action='/buscar' class='buscador'>"
            f"<input type='search' name='q' placeholder='una IP, un dominio o "
            f"un rango (ej: 1.2.3.4, ejemplo.com, 203.0.113.0/24)' "
            f"value='{html.escape(consulta)}' autofocus>"
            f"<button type='submit'>Buscar</button></form>"
        )

        if fuente_pedida:
            return caja + self._explorar_fuente(fuente_pedida, consulta)
        if not consulta:
            return caja + self._indice_de_fuentes()

        intel = Intel(self.ruta_db)
        try:
            datos = intel.buscar(consulta)
            estados = {e["nombre"]: e for e in intel.estado()}
        finally:
            intel.close()

        if not datos["hallazgos"]:
            # Que NO figure también es información, y hay que decirla sin
            # ambigüedad: "no lo encontramos" no es "es seguro".
            return caja + (
                f"<div class='caja'><p class='bien'>"
                f"<b>{html.escape(consulta)}</b> no figura en ninguno de los "
                f"feeds.</p><p class='sub'>Eso no quiere decir que sea seguro: "
                f"quiere decir que ninguna de las listas que bajamos lo "
                f"menciona. Secure-Intel no emite veredictos.</p></div>")

        filas = []
        for h in datos["hallazgos"]:
            estado = estados.get(h["fuente"], {})
            salud = estado.get("salud", "")
            chapa = ("<span class='chip mal'>fuente crítica</span>" if salud == "critica"
                     else "<span class='chip alerta'>fuente vieja</span>" if salud == "vieja"
                     else "<span class='chip bien'>fuente al día</span>")
            primero = h.get("primero") or h.get("visto") or 0
            filas.append(
                f"<tr><td>{html.escape(h['fuente'])}</td>"
                f"<td>{html.escape(h['categoria'])}</td>"
                f"<td>{html.escape(str(h.get('valor', '')))}</td>"
                f"<td>{_fecha(primero)}</td>"
                f"<td>{_fecha(h.get('visto'))}</td>"
                f"<td>{chapa}</td></tr>")

        extras = []
        geo = datos.get("geo") or {}
        if geo.get("pais"):
            extras.append(f"país: <b>{html.escape(geo['pais'])}</b>")
        if geo.get("proveedor"):
            extras.append(f"proveedor: {html.escape(geo['proveedor'])}")
        if geo.get("asn"):
            extras.append(f"ASN: {html.escape(str(geo['asn']))}")
        if datos["es_tor"]:
            # Se dice aparte porque no es un veredicto: un nodo de salida de
            # TOR no es malicioso por ser TOR.
            extras.append("es un <b>nodo de salida de TOR</b> (dato, no veredicto)")

        return caja + (
            f"<div class='caja'>"
            f"<p class='mal'><b>{html.escape(consulta)}</b> figura en "
            f"{len(datos['hallazgos'])} fuente(s). Tipo detectado: "
            f"{html.escape(datos['tipo'])}.</p>"
            + (f"<p class='sub'>{' &middot; '.join(extras)}</p>" if extras else "")
            + f"<table><tr><th>Fuente</th><th>Categoría</th><th>Coincidencia</th>"
              f"<th>Primera vez acá</th><th>Última vez</th><th>Estado</th></tr>"
              f"{''.join(filas)}</table>"
            f"<p class='sub'>Esto es lo que se sabe, no una decisión. "
            f"Qué hacer con este indicador lo deciden SecureProxy, SecureDNS "
            f"y SecureHIPS con sus propias reglas.</p></div>")

    def _indice_de_fuentes(self) -> str:
        intel = Intel(self.ruta_db)
        try:
            cuentas = intel.cuantos_por_fuente()
        finally:
            intel.close()
        if not cuentas:
            return ""
        tarjetas = "".join(
            f"<a class='fuente-link' href='/buscar?f={quote_plus(nombre)}'>"
            f"<span class='fuente-num'>{miles(cantidad)}</span>"
            f"<span>{html.escape(nombre)}</span></a>"
            for nombre, cantidad in sorted(cuentas.items())
        )
        return (f"<div class='caja'><h2 style='margin-top:0;font-size:1rem'>"
                f"Explorar por fuente</h2><div class='fuentes-grilla'>"
                f"{tarjetas}</div></div>")

    def _explorar_fuente(self, nombre: str, contiene: str) -> str:
        intel = Intel(self.ruta_db)
        try:
            filas = intel.por_fuente(nombre, limite=200, contiene=contiene)
            total = intel.cuantos_por_fuente().get(nombre, 0)
        finally:
            intel.close()
        cuerpo = "".join(
            f"<tr><td>{html.escape(f['valor'])}</td>"
            f"<td>{html.escape(f['tipo'])}</td>"
            f"<td>{html.escape(f['categoria'])}</td>"
            f"<td>{_fecha(f.get('primero') or f.get('visto'))}</td></tr>"
            for f in filas
        ) or "<tr><td colspan='4'>Nada con ese texto en esta fuente.</td></tr>"
        aviso = ""
        if total > len(filas) and not contiene:
            # Se dice cuántas se están mostrando. Una tabla recortada en
            # silencio se lee como "esto es todo lo que hay".
            aviso = (f"<p class='sub'>Mostrando {len(filas)} de {miles(total)}. "
                     f"Usá el buscador de arriba para filtrar.</p>")
        return (f"<div class='caja'><h2 style='margin-top:0;font-size:1rem'>"
                f"{html.escape(nombre)}</h2>{aviso}"
                f"<table><tr><th>Indicador</th><th>Tipo</th><th>Categoría</th>"
                f"<th>Primera vez acá</th></tr>{cuerpo}</table>"
                f"<p><a href='/buscar'>&larr; volver a las fuentes</a></p></div>")

    def _historial(self) -> str:
        from datetime import datetime

        intel = Intel(self.ruta_db)
        try:
            filas = intel.historial(25)
        finally:
            intel.close()
        if not filas:
            return "<tr><td colspan='7'>Todavía no se actualizó nada.</td></tr>"
        salida = []
        for f in filas:
            cuando = datetime.fromtimestamp(f["ts"]).strftime("%d/%m %H:%M")
            if not f["ok"]:
                resultado = "<span class='chip mal'>falló</span>"
            elif f["cambio"]:
                resultado = "<span class='chip bien'>cambió</span>"
            else:
                # Se baja bien pero trae lo mismo. Una vez es normal; muchas
                # seguidas es lo que el aviso de arriba marca como congelado.
                resultado = "<span class='chip alerta'>sin cambios</span>"
            dif = f["diferencia"]
            texto_dif = f"+{dif}" if dif > 0 else (str(dif) if dif else "0")
            salida.append(
                f"<tr><td>{cuando}</td><td>{html.escape(f['fuente'])}</td>"
                f"<td>{resultado}</td>"
                f"<td class='num'>{miles(f['antes'])}</td>"
                f"<td class='num'>{miles(f['despues'])}</td>"
                f"<td class='num'>{texto_dif}</td>"
                f"<td class='detalle'>{html.escape(f['error'] or '-')}</td></tr>")
        return "".join(salida)

    def _estado(self) -> dict:
        intel = Intel(self.ruta_db)
        try:
            fuentes = intel.estado()
            total = sum(f["total"] for f in fuentes if f["ok"])
        finally:
            intel.close()
        criticas = [f["nombre"] for f in fuentes if f.get("salud") == "critica"]
        viejas = [f["nombre"] for f in fuentes if f.get("salud") == "vieja"]
        congeladas = [f["nombre"] for f in fuentes
                      if "no cambia" in (f.get("por_que") or "")]
        return {
            "fuentes": fuentes, "total": total, "criticas": criticas,
            "viejas": viejas, "congeladas": congeladas,
            "hay_datos": bool(fuentes),
        }

    # --------------------------------------------------------- página

    def _pagina(self, buscar: bool = False) -> str:
        from urllib.parse import parse_qs

        aviso = (parse_qs(urlsplit(self.path).query).get("aviso") or [""])[0]
        datos = self._estado()
        historial = self._historial()
        if buscar:
            return _plantilla("Buscador - Secure-Intel", self._bloque_busqueda())

        if not datos["hay_datos"]:
            resumen = ("<p class='mal'>Todavía no se bajó ningún feed. Apretá "
                       "«Actualizar ahora» o corré <code>python scripts/actualizar.py "
                       "--forzar</code>.</p>")
        elif datos["criticas"]:
            resumen = (f"<p class='mal'>Hay {len(datos['criticas'])} fuente(s) en "
                       f"estado crítico: <b>{html.escape(', '.join(datos['criticas']))}</b>. "
                       "El resto de la suite sigue bloqueando, pero con datos viejos.</p>")
        elif datos["viejas"]:
            resumen = (f"<p class='alerta-txt'>{len(datos['viejas'])} fuente(s) "
                       f"para mirar: <b>{html.escape(', '.join(datos['viejas']))}</b>.</p>")
        else:
            resumen = "<p class='bien'>Todas las fuentes al día.</p>"

        if datos["congeladas"]:
            # El aviso va aparte y arriba porque es el que nadie espera: la
            # fuente figura como recién bajada y su contenido está detenido.
            resumen += (
                f"<p class='mal'>&#9888; {html.escape(', '.join(datos['congeladas']))} "
                "se baja correctamente pero <b>su contenido no cambia</b>. "
                "Se descarga, contesta 200 y trae siempre el mismo archivo: la "
                "inteligencia está congelada aunque la fecha diga lo contrario.</p>")

        ETIQUETA = {"fresca": ("bien", "al día"), "vieja": ("alerta", "vieja"),
                    "critica": ("mal", "crítica")}
        filas = []
        for f in datos["fuentes"]:
            clase, texto = ETIQUETA.get(f.get("salud", "fresca"), ("bien", "al día"))
            congelado = f.get("congelado_horas")
            cambio = ("nunca" if congelado is None
                      else "recién" if congelado < 1
                      else hace_cuanto(congelado))
            filas.append(
                f"<tr><td>{html.escape(f['nombre'])}</td>"
                f"<td><span class='chip {clase}'>{texto}</span></td>"
                f"<td class='num'>{miles(f['total'])}</td>"
                f"<td>{hace_cuanto(f['hace_horas'])}</td>"
                f"<td>{cambio}</td>"
                f"<td class='detalle'>"
                f"{html.escape(f.get('por_que') or f['error'] or '-')}</td></tr>")

        return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<title>Secure-Intel</title>
<style>
a{{color:#8fb8e8}}
body{{background:#0f1115;color:#e6e6e6;font-family:Segoe UI,sans-serif;margin:0;padding:2rem}}
h1{{margin:0 0 .2rem}} .sub{{color:#8b93a7;margin:0 0 1.5rem}}
.caja{{background:#161922;border:1px solid #2a2e37;border-radius:10px;padding:1rem 1.2rem;margin-bottom:1.2rem}}
table{{width:100%;border-collapse:collapse}}
th,td{{text-align:left;padding:.55rem .4rem;border-bottom:1px solid #2a2e37}}
th{{color:#8b93a7;font-weight:600;font-size:.85rem}}
.num{{text-align:right;font-family:Consolas,monospace;padding-right:1.5rem}}
.detalle{{color:#8b93a7;font-size:.85rem;max-width:32rem}}
.chip{{padding:.1rem .5rem;border-radius:6px;font-size:.8rem}}
.chip.bien{{background:#1d3527;color:#7bd88f}}
.chip.alerta{{background:#3a3320;color:#e3b341}}
.chip.mal{{background:#3a2020;color:#ff8a8a}}
p.bien{{color:#7bd88f}} p.mal{{color:#ff8a8a}} p.alerta-txt{{color:#e3b341}}
.acciones{{display:flex;gap:.5rem;align-items:center}}
.acciones form{{margin:0}}
.boton{{display:inline-block;background:#1f2430;border:1px solid #2a2e37;color:#e6e6e6;
        padding:.5rem .9rem;border-radius:8px;text-decoration:none;cursor:pointer;font:inherit}}
.buscador{{display:flex;gap:.5rem;margin-bottom:1.2rem}}
.buscador input{{flex:1;background:#1a1d24;color:#e6e6e6;border:1px solid #2a2e37;
   border-radius:8px;padding:.6rem .8rem;font-size:.95rem}}
.buscador button{{background:#1f2430;color:#e6e6e6;border:1px solid #2a2e37;
   border-radius:8px;padding:.6rem 1.1rem;cursor:pointer}}
.fuentes-grilla{{display:flex;gap:.8rem;flex-wrap:wrap}}
.fuente-link{{display:flex;flex-direction:column;gap:.2rem;background:#1a1d24;
   border:1px solid #2a2e37;border-radius:9px;padding:.7rem 1rem;
   text-decoration:none;color:#e6e6e6;min-width:130px}}
.fuente-num{{font-size:1.3rem;font-weight:600;font-family:Consolas,monospace}}
.aviso{{background:#1d2a3a;border:1px solid #2f4a6b;border-radius:8px;padding:.7rem 1rem;margin-bottom:1rem}}
</style></head><body>
<h1>Secure-Intel</h1>
<p class="sub">de dónde salen los feeds de toda la suite</p>
{f'<div class="aviso">{html.escape(aviso)}</div>' if aviso else ''}
<div class="caja">
  {resumen}
  <p class="sub" style="margin:.4rem 0 0">
    {miles(datos['total'])} indicadores en total. Esto no bloquea nada por su cuenta:
    SecureProxy, SecureDNS y SecureHIPS leen esta base y deciden ellos.
  </p>
</div>
<div class="caja">
  <table>
    <tr><th>Fuente</th><th>Estado</th><th class="num">Entradas</th>
        <th>Última bajada</th><th>Último cambio real</th><th>Detalle</th></tr>
    {''.join(filas) or '<tr><td colspan="6">Sin datos todavía.</td></tr>'}
  </table>
</div>
<div class="caja">
  <h2 style="margin-top:0;font-size:1rem">Últimas actualizaciones</h2>
  <p class="sub" style="margin:0 0 .6rem">
    Cada intento, salga bien o mal. Contesta lo que el estado de arriba no
    puede: desde cuándo viene fallando algo, y si el feed crece o encoge.
  </p>
  <table>
    <tr><th>Cuándo</th><th>Fuente</th><th>Resultado</th>
        <th class="num">Antes</th><th class="num">Después</th>
        <th class="num">Cambio</th><th>Detalle</th></tr>
    {historial}
  </table>
</div>
<div class="acciones">
  <a class="boton" href="/buscar">Buscar indicador</a>
  <form method="post" action="/actualizar"><button class="boton" type="submit">Actualizar ahora</button></form>
  <form method="post" action="/apagar" onsubmit="return confirm('¿Apagar Secure-Intel?')">
    <button class="boton" type="submit">Apagar Secure-Intel</button>
  </form>
</div>
</body></html>"""


def _plantilla(titulo: str, cuerpo: str) -> str:
    return f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<title>{titulo}</title>{ESTILOS}</head><body>
<h1>Secure-Intel</h1>
<p class="sub"><a href="/">estado de los feeds</a> &middot;
<a href="/buscar">buscador</a></p>
{cuerpo}
</body></html>"""


def build_dashboard_server(host: str, port: int, ruta_db: str,
                           actualizar_ahora=None, apagar=None) -> ThreadingHTTPServer:
    handler = type("InjectedIntelHandler", (IntelRequestHandler,), {
        "ruta_db": str(ruta_db),
        "actualizar_ahora": staticmethod(actualizar_ahora) if callable(actualizar_ahora) else None,
        "apagar": staticmethod(apagar) if callable(apagar) else None,
    })
    servidor = ThreadingHTTPServer((host, port), handler)
    servidor.daemon_threads = True
    return servidor
