"""Dashboard unificado de SecureCenter (puerto 8899).

Mismo estilo oscuro que el resto de la suite. Estructura:
- Barra global arriba: salud de los cuatro + botones globales (Encender
  núcleo, Encender VPN, Apagar todo, Pánico).
- Un apartado por proyecto: su estado, sus botones de iniciar/parar ese
  servicio solo, y el link a su propio panel.
- Pestaña "Línea de tiempo": los eventos de todos, mezclados por hora.

Las operaciones largas (aprovisionar la VPN, encender el núcleo) corren en un
hilo aparte, de a una por vez, para no colgar la página. Su salida se ve EN
VIVO en la consola de arriba, línea por línea a medida que ocurre, y al
terminar ese mismo bloque queda verde si salió bien o rojo si falló.

La página se actualiza por SSE y NO recargándose. Antes tenía un
`<meta refresh>` cada 5 segundos, y el problema no era la frecuencia sino que
recargaba todo: volvía a la primera pestaña, reseteaba el scroll y mandaba la
consola al principio justo mientras estabas leyendo un encendido de varios
minutos. Ahora se repintan solo los pedazos que cambiaron. Ver
`_fragmentos` y `_serve_eventos`.
"""

import html as html_lib
import json
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .health import ACTIVO, APAGADO, PARCIAL, state_snapshot
from .logger_db import LoggerDB
from .logs import collect_logs
from .orchestrator import Orchestrator
from .projects import PROJECT_SPECS


def formatear_fecha(iso: str) -> str:
    """El timestamp guardado, legible y EN HORA LOCAL.

    En la base cada proyecto guarda en UTC y en ISO completo
    ("2026-08-04T01:27:32.698423+00:00") porque así se ordena bien como texto
    y no depende de la zona horaria de la máquina que lo escribió. Pero
    mostrarlo tal cual es ilegible, y encima confunde: no es la hora que marca
    tu reloj. Este panel mostraba el ISO crudo con un "(UTC)" al lado como
    disculpa, que es lo mismo que hacía el de SecureDNS antes de arreglarlo.

    Es la misma función que ya tiene SecureDNS, con el mismo formato
    (DD/MM/AAAA HH:MM:SS), para que las fechas se lean igual en toda la suite.

    La conversión es a la hora local de la máquina donde corre el panel, y no
    a una zona fija escrita en el código: en tu PC eso es Buenos Aires, y si
    algún día esto corre en un servidor con otra hora, va a mostrar la de ahí,
    que es lo correcto.

    Si el texto no se puede parsear se devuelve tal cual: es preferible una
    fecha fea a una fila sin fecha o a una excepción que tire abajo la tabla.
    """
    try:
        momento = datetime.fromisoformat(str(iso))
    except (TypeError, ValueError):
        return str(iso)
    # Sin tzinfo se asume UTC, que es lo que escriben los proyectos.
    if momento.tzinfo is None:
        momento = momento.replace(tzinfo=timezone.utc)
    return momento.astimezone().strftime("%d/%m/%Y %H:%M:%S")


class DashboardRequestHandler(BaseHTTPRequestHandler):
    orchestrator: Orchestrator
    logger_db: LoggerDB

    MAX_CLIENTES_SSE = 12
    _sse_lock = threading.Lock()
    _sse_clientes = 0

    _bg_lock = threading.Lock()
    _bg_running: str | None = None
    # Resultado de la última operación, para mostrarlo arriba del dashboard.
    # Sin esto, apretar un botón que falla "parece que no hace nada".
    _last_result: tuple[str, bool, list[str]] | None = None
    # Salida en vivo de la operación en curso: se va llenando mientras corre.
    _live_lines: list[str] = []

    HOSTS_PERMITIDOS = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass

    # ------------------------------------------------------------ defensas
    #
    # Este panel es el más peligroso de la suite: desde acá se apaga TODA la
    # protección de la máquina y se dispara PÁNICO. Y escucha en localhost,
    # que no quiere decir seguro: cualquier página que visites le puede mandar
    # pedidos. Son las mismas dos defensas que ya tienen SecureDNS y
    # SecureHIPS, y acá faltaban.

    def _host_permitido(self) -> bool:
        """Contra DNS rebinding.

        Sin esto, alguien publica un nombre con TTL 0, te hace entrar, y
        después lo reapunta a 127.0.0.1. A partir de ahí su JavaScript queda
        del mismo origen que este panel y puede LEER las respuestas: qué
        tenés corriendo, qué se bloqueó y cuándo.
        """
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
        """Contra CSRF.

        Pasar los botones de GET a POST fue el primer paso y estuvo bien: un
        GET lo dispara un `<img src="...">` con solo cargar la página. Pero
        POST solo no alcanza: un formulario `application/x-www-form-urlencoded`
        se puede mandar a otro origen sin que el navegador pida permiso, así
        que cualquier web podía autoenviarte un POST a /panic o a /stop-all.
        Lo que sí frena eso es mirar de dónde vino el pedido.
        """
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

    def _rechazar(self) -> None:
        self.send_error(403, "pedido rechazado por su origen")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/")
        if path == "/health":
            return self._plain("ok")
        if not self._host_permitido():
            return self._rechazar()
        if path == "/eventos":
            return self._serve_eventos()
        self._serve_dashboard()

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/")
        if not self._host_permitido() or not self._origen_confiable():
            return self._rechazar()
        routes = {
            "/start-core": ("encender núcleo", lambda o, p: o.execute(o.plan_start_core(), "start_core", progress=p)),
            "/stop-all": ("apagar todo", lambda o, p: o.execute(o.plan_stop_all(), "stop_all", progress=p)),
            "/start-vpn": ("encender VPN", lambda o, p: o.execute(o.plan_start_vpn(), "start_vpn", progress=p)),
            "/stop-vpn": ("apagar VPN", lambda o, p: o.execute(o.plan_stop_vpn(), "stop_vpn", progress=p)),
            "/panic": ("pánico", lambda o, p: o.execute(o.plan_panic(), "panic", progress=p)),
        }
        if path in routes:
            label, op = routes[path]
            return self._start_background(label, op)
        if path == "/start-one":
            return self._individual(start=True)
        if path == "/stop-one":
            return self._individual(start=False)
        self._redirect()

    def _individual(self, start: bool) -> None:
        # Extraer parámetros del body form-urlencoded
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8") if length else ""
        key = (parse_qs(body).get("p") or [""])[0]
        
        # Contra PROJECT_SPECS y no contra una tupla escrita a mano: agregar
        # un proyecto al registro tiene que alcanzar para que su botón ande,
        # sin acordarse de esta línea.
        if key not in {s.key for s in PROJECT_SPECS}:
            return self._redirect()
        verb = "iniciar" if start else "detener"

        def op(o: Orchestrator, progreso):
            steps = o.plan_start_one(key) if start else o.plan_stop_one(key)
            return o.execute(steps, f"{verb}_{key}", progress=progreso)

        self._start_background(f"{verb} {key}", op)

    def _start_background(self, label: str, op) -> None:
        base = DashboardRequestHandler
        with base._bg_lock:
            if base._bg_running is not None:
                self.logger_db.log_event(
                    "ocupado", f"ya hay una operación en curso ({base._bg_running}); '{label}' ignorado", ok=False
                )
                return self._redirect()
            base._bg_running = label
            # Consola en vivo: arranca vacía y se va llenando mientras la
            # operación corre. La página se refresca sola cada 5 segundos y
            # muestra lo que haya hasta ese momento.
            base._live_lines = []

        def anotar(linea: str) -> None:
            with base._bg_lock:
                base._live_lines.append(linea)

        def runner():
            try:
                res = op(self.orchestrator, anotar)
                with base._bg_lock:
                    base._last_result = (label, bool(getattr(res, "ok", True)), list(getattr(res, "lines", [])))
            except Exception as exc:  # noqa: BLE001
                self.logger_db.log_event(label, f"error inesperado: {exc}", ok=False)
                with base._bg_lock:
                    base._last_result = (label, False, [f"error inesperado: {exc}"])
            finally:
                with base._bg_lock:
                    base._bg_running = None

        threading.Thread(target=runner, daemon=True).start()
        self._redirect()

    def _plain(self, text: str) -> None:
        body = text.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _redirect(self) -> None:
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def _fragmentos(self) -> dict:
        """Los pedazos de la página que cambian solos, con una firma.

        Los usan el HTML inicial y el canal de eventos. La firma (`revision`)
        existe para no mandar por el canal lo mismo que ya está en pantalla:
        sin eso, cada cinco segundos se repintaría todo el DOM, se perdería la
        selección de texto y el scroll de la consola volvería arriba, que es
        justo lo que se venía a arreglar.
        """
        cfg = self.orchestrator.cfg
        projects = self.orchestrator.projects
        health = state_snapshot(cfg)

        base = DashboardRequestHandler
        with base._bg_lock:
            bg = base._bg_running
            last = base._last_result
            vivas = list(base._live_lines)

        # Tres estados, no dos: "parcial" es el caso de la VPN con su
        # dashboard arriba pero el túnel sin conectar (antes se mostraba
        # "activo" y era engañoso).
        ETIQUETAS = {
            ACTIVO: ("#7bd88f", "activo"),
            PARCIAL: ("#e0b341", "sin conectar"),
            APAGADO: ("#9aa0a6", "apagado"),
        }

        def dot(estado: str) -> str:
            color, txt = ETIQUETAS.get(estado, ETIQUETAS[APAGADO])
            return f"<span style='color:{color}'>&#9679; {txt}</span>"

        cards = "".join(
            f"<div class='card'><div class='value' style='font-size:1.1rem'>{dot(health[s.key])}</div>"
            f"<div class='label'>{s.display_name}<br><span style='font-size:0.8rem'>{s.role}</span></div></div>"
            for s in PROJECT_SPECS
        )

        # La consola: mientras la operación corre muestra la salida EN VIVO
        # (ámbar), y al terminar el mismo bloque queda verde o rojo con el
        # detalle completo. Antes no se veía nada hasta el final, y una
        # operación de varios minutos parecía colgada.
        if bg:
            titulo = f"EN CURSO: {html_lib.escape(bg)}"
            cuerpo = vivas or ["arrancando..."]
            clase = "resultado run"
        elif last:
            etiqueta, ok_last, lineas = last
            clase = "resultado ok" if ok_last else "resultado err"
            titulo = ("OK" if ok_last else "FALLÓ") + f": {html_lib.escape(etiqueta)}"
            cuerpo = lineas
        else:
            clase = titulo = ""
            cuerpo = []

        if titulo:
            # Se muestran las últimas líneas y se sigue sola hacia abajo, como
            # una consola de verdad: lo último que pasó siempre a la vista.
            detalle = "".join(f"<div>{html_lib.escape(l)}</div>" for l in cuerpo[-200:])
            last_line = (
                f"<div class='{clase}'><strong>{titulo}</strong>"
                f"<pre class='consola' id='consola'>{detalle}</pre></div>"
            )
        else:
            last_line = ""

        sections = "".join(self._project_section(s, projects, health[s.key]) for s in PROJECT_SPECS)

        timeline = collect_logs(cfg, projects, per_source=40)[:60]
        if timeline:
            rows = "".join(
                f"<tr><td class='fecha'>{html_lib.escape(formatear_fecha(r.timestamp))}</td>"
                f"<td>{html_lib.escape(r.project)}</td>"
                f"<td>{html_lib.escape(r.kind)}</td>"
                f"<td>{html_lib.escape(r.detail)}</td></tr>"
                for r in timeline
            )
        else:
            rows = "<tr><td colspan='4'>Sin eventos todavía (o los proyectos nunca corrieron).</td></tr>"

        not_found = [s.display_name for s in PROJECT_SPECS if not projects[s.key].found]
        warn = (
            f"<p class='warn'>No encontré: {', '.join(not_found)}. Revisá las rutas en config/config.yaml.</p>"
            if not_found else ""
        )

        return {
            # La firma incluye la cantidad de líneas vivas para que la consola
            # se siga viendo avanzar durante una operación larga, que es el
            # momento en que uno más mira la pantalla.
            "revision": f"{sorted(health.items())}|{bg}|{len(vivas)}|{len(timeline)}|{bool(last)}",
            "cards": cards,
            "consola": last_line,
            "secciones": sections,
            "timeline": rows,
            "aviso": warn,
        }

    def _serve_eventos(self) -> None:
        """Canal de eventos (SSE): la respuesta queda abierta y se mandan los
        fragmentos cuando cambian.

        Reemplaza al `<meta refresh>` de cada 5 segundos. El problema de aquel
        no era la frecuencia sino que recargaba la página entera: volvía a la
        primera pestaña, reseteaba el scroll y mandaba la consola al principio
        justo mientras estabas leyendo un encendido que tardaba minutos.

        SSE y no WebSockets porque esto va en UNA sola dirección (el servidor
        avisa, el navegador muestra), y para eso alcanza HTTP común, sin
        handshake ni dependencias nuevas. Es lo mismo que ya usan los paneles
        de SecureProxy, SecureDNS y SecureHIPS.
        """
        base = DashboardRequestHandler
        with base._sse_lock:
            if base._sse_clientes >= self.MAX_CLIENTES_SSE:
                self.send_error(503, "demasiadas pestañas abiertas")
                return
            base._sse_clientes += 1
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            ultima = None
            latido = 0
            while True:
                datos = self._fragmentos()
                if datos["revision"] != ultima:
                    ultima = datos["revision"]
                    self.wfile.write(
                        f"data: {json.dumps(datos, ensure_ascii=False)}\n\n".encode("utf-8")
                    )
                    self.wfile.flush()
                    latido = 0
                else:
                    latido += 1
                    # Un comentario cada ~15 s mantiene viva la conexión y, si
                    # la pestaña ya se cerró, es lo que lo detecta: falla el
                    # write y el hilo termina en vez de quedar colgado.
                    if latido >= 5:
                        self.wfile.write(b": latido\n\n")
                        self.wfile.flush()
                        latido = 0
                time.sleep(3)
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass
        finally:
            with base._sse_lock:
                base._sse_clientes -= 1

    def _serve_dashboard(self) -> None:
        frag = self._fragmentos()
        cards = frag["cards"]
        last_line = frag["consola"]
        sections = frag["secciones"]
        rows = frag["timeline"]
        warn = frag["aviso"]

        page = f"""<!DOCTYPE html><html lang="es"><head>
<meta charset="utf-8">
<title>SecureCenter</title>
<style>
  * {{ box-sizing:border-box; }}
  body {{ font-family:-apple-system,"Segoe UI",sans-serif; background:#0f1115; color:#e6e6e6; padding:2rem; max-width:1000px; margin:0 auto; }}
  h1 {{ font-size:1.5rem; margin-bottom:0.25rem; }}
  h2 {{ font-size:1.05rem; }}
  .subtitle {{ color:#9aa0a6; font-size:0.85rem; margin-top:0; }}
  .stats {{ display:flex; gap:1rem; margin:1.25rem 0; flex-wrap:wrap; }}
  .card {{ background:#1a1d24; border-radius:8px; padding:0.9rem 1.3rem; min-width:150px; }}
  .card .label {{ color:#9aa0a6; font-size:0.9rem; }}
  .globalbar {{ display:flex; gap:0.5rem; flex-wrap:wrap; margin:1rem 0 0.5rem; }}
  .project {{ background:#141720; border:1px solid #2a2e37; border-radius:10px; padding:1rem 1.25rem; margin:1rem 0; }}
  .project .head {{ display:flex; justify-content:space-between; align-items:center; }}
  .project .head h2 {{ display:flex; align-items:center; gap:0.5rem; margin:0.3rem 0; }}
  /* El agarradero para reordenar. Son dos columnas de tres puntos hechas con
     el caracter de puntos suspensivos vertical, sin imagenes ni iconos
     externos: el panel tiene que seguir funcionando sin internet. */
  .agarradero {{ cursor:grab; color:#5a616e; font-size:1.1rem; letter-spacing:-3px;
                 user-select:none; padding:0 0.15rem; }}
  .agarradero:hover {{ color:#9aa0a6; }}
  .agarradero:active {{ cursor:grabbing; }}
  /* La tarjeta que se esta arrastrando y el lugar donde va a caer. */
  .project.arrastrando {{ opacity:0.4; }}
  .project.destino {{ border-color:#7fb2ff; }}
  table {{ width:100%; border-collapse:collapse; margin-top:0.5rem; }}
  th,td {{ text-align:left; padding:0.45rem 0.7rem; border-bottom:1px solid #2a2e37; font-size:0.82rem; }}
  th {{ color:#9aa0a6; font-weight:500; }}
  a {{ color:#7fb2ff; }}
  .warn {{ color:#ff8a8a; font-size:0.85rem; }}
  /* La fecha en una sola linea: sin esto, "04/08/2026 01:27:32" se parte en
     dos renglones cuando la columna se angosta y la tabla queda ilegible. */
  td.fecha {{ white-space:nowrap; }}
  .resultado {{ border-radius:8px; padding:0.7rem 1rem; margin:0.75rem 0; font-size:0.85rem; }}
  .resultado ul {{ margin:0.4rem 0 0; padding-left:1.2rem; }}
  /* En curso: ámbar, el mismo color que "sin conectar", para que se lea como
     "esto todavía no terminó" y no como éxito ni como error. */
  .resultado.run {{ background:#2a2411; border:1px solid #3d3316; color:#e6d08a; }}
  .resultado.ok {{ background:#16241a; border:1px solid #1e3a26; color:#b7e3c2; }}
  .resultado.err {{ background:#2a1618; border:1px solid #3a1f22; color:#ffb3b3; }}
  /* La consola propiamente dicha: monoespaciada, con alto máximo y scroll
     propio, para que un encendido largo no empuje el resto de la página
     hasta el infinito. */
  .consola {{ margin:0.5rem 0 0; max-height:16rem; overflow-y:auto; white-space:pre-wrap;
             word-break:break-word; font-family:Consolas,"Courier New",monospace;
             font-size:0.8rem; line-height:1.45; background:#00000033;
             border-radius:6px; padding:0.5rem 0.7rem; }}
  button {{ background:#2a2e37; border:none; color:#e6e6e6; border-radius:6px; padding:0.5rem 1rem; cursor:pointer; font-size:0.85rem; }}
  button.ok-btn {{ background:#1e3a26; color:#7bd88f; }}
  button.danger-btn {{ background:#3a1f22; color:#ff8a8a; }}
  .tabs {{ display:flex; gap:0.5rem; margin-top:1.5rem; border-bottom:1px solid #2a2e37; }}
  /* Las pestañas son <button>, así que heredaban el border-radius de la
     regla de arriba y la línea azul del subrayado salía curvada en las
     puntas. Se lo sacamos explícitamente: acá la línea tiene que ser recta,
     de lado a lado, como en los dashboards de SecureProxy y SecureDNS. */
  .tab-btn {{ background:none; border:none; border-radius:0; color:#9aa0a6; padding:0.6rem 1rem; cursor:pointer; font-size:0.85rem; font-family:inherit; border-bottom:2px solid transparent; }}
  .tab-btn.active {{ color:#e6e6e6; border-bottom:2px solid #7fb2ff; }}
  .tab-panel {{ display:none; padding-top:1rem; }}
  .tab-panel.active {{ display:block; }}
  form {{ display:inline; }}
</style></head><body>
  <h1>SecureCenter</h1>
  <p class="subtitle">Centro de control del stack - <span id="estado">en vivo</span></p>
  <div id="aviso">{warn}</div><div id="consola-bloque">{last_line}</div>
  <div class="stats" id="tarjetas">{cards}</div>

  <div class="globalbar">
    <form method="post" action="/start-core" onsubmit="return confirm('¿Encender el núcleo (SecureProxy + SecureDNS) y dejarlo con inicio automático?')"><button class="ok-btn" type="submit">Encender núcleo</button></form>
    <form method="post" action="/start-vpn" onsubmit="return confirm('¿Encender la VPN? Levanta laboratorio, aprovisiona y conecta (1-3 min).')"><button type="submit">Encender VPN (todo en uno)</button></form>
    <form method="post" action="/stop-vpn" onsubmit="return confirm('¿Apagar solo la VPN?')"><button type="submit">Apagar VPN</button></form>
    <form method="post" action="/stop-all" onsubmit="return confirm('¿Apagar TODO (núcleo + VPN + autostart)?')"><button class="danger-btn" type="submit">Apagar todo</button></form>
    <form method="post" action="/panic" onsubmit="return confirm('PÁNICO: revierte firewall/kill switch y apaga todo, pase lo que pase. ¿Seguro?')"><button class="danger-btn" type="submit">PÁNICO</button></form>
  </div>

  <div class="tabs">
    <button class="tab-btn active" data-tab="servicios" onclick="showTab('servicios',this)">Servicios</button>
    <button class="tab-btn" data-tab="timeline" onclick="showTab('timeline',this)">Línea de tiempo</button>
  </div>

  <div id="tab-servicios" class="tab-panel active">
    <div id="secciones">{sections}</div>
  </div>

  <div id="tab-timeline" class="tab-panel">
    <h2>Eventos de las cuatro herramientas, por hora</h2>
    <table><tr><th>Fecha y hora</th><th>Proyecto</th><th>Tipo</th><th>Detalle</th></tr>
    <tbody id="timeline">{rows}</tbody></table>
  </div>

<script>
var K='securecenter_tab';
function showTab(n,b){{document.querySelectorAll('.tab-panel').forEach(function(e){{e.classList.remove('active');}});document.querySelectorAll('.tab-btn').forEach(function(e){{e.classList.remove('active');}});document.getElementById('tab-'+n).classList.add('active');b.classList.add('active');try{{localStorage.setItem(K,n);}}catch(e){{}}}}
(function(){{var s=null;try{{s=localStorage.getItem(K);}}catch(e){{}}if(s){{var b=document.querySelector('.tab-btn[data-tab="'+s+'"]');if(b)showTab(s,b);}}}})();
/* La consola arranca mostrando el final, como una terminal de verdad. */
function alFinal(){{var c=document.getElementById('consola');if(c)c.scrollTop=c.scrollHeight;}}
alFinal();

/* Actualizacion en vivo por SSE, en lugar del <meta refresh> de cada 5s que
   habia antes. Aquel recargaba la pagina entera: volvia a la primera
   pestania, reseteaba el scroll y mandaba la consola al principio justo
   mientras estabas leyendo un encendido de varios minutos. */
(function(){{
  var estado=document.getElementById('estado');
  function volverAlRefresco(){{
    if(estado)estado.textContent='se actualiza cada 5 segundos';
    setTimeout(function(){{location.reload();}},5000);
  }}
  if(!window.EventSource){{volverAlRefresco();return;}}
  function pintar(id,html){{
    var n=document.getElementById(id);
    /* Solo se toca el DOM si cambio: si no, se pierde la seleccion de texto
       y parpadea sin motivo. */
    if(n&&n.innerHTML!==html)n.innerHTML=html;
  }}
  var fuente=new EventSource('/eventos');
  window.fuenteDeEventos=fuente;
  var fallas=0;
  fuente.onmessage=function(ev){{
    fallas=0;
    if(estado)estado.textContent='en vivo';
    var d=JSON.parse(ev.data);
    pintar('aviso',d.aviso);
    pintar('tarjetas',d.cards);
    var antes=document.getElementById('secciones');
    if(antes&&antes.innerHTML!==d.secciones){{
      antes.innerHTML=d.secciones;
      /* El canal reemplaza las secciones enteras, asi que hay que volver a
         acomodarlas como las dejaste. Sin esto, el orden que elegiste se
         perderia solo a los pocos segundos. */
      if(window.aplicarOrdenGuardado)window.aplicarOrdenGuardado();
    }}
    pintar('timeline',d.timeline);
    var c=document.getElementById('consola-bloque');
    if(c&&c.innerHTML!==d.consola){{c.innerHTML=d.consola;alFinal();}}
  }};
  fuente.onerror=function(){{
    /* EventSource reconecta solo. Recien si insiste en fallar se vuelve al
       refresco clasico, para no quedar con una pagina congelada. */
    if(estado)estado.textContent='reconectando...';
    fallas+=1;
    if(fallas>=3){{fuente.close();volverAlRefresco();}}
  }};
}})();

/* ------------------------------------------------------------------
   Reordenar las tarjetas arrastrando el agarradero.

   El orden se guarda en localStorage y se vuelve a aplicar despues de CADA
   actualizacion por SSE. Eso ultimo no es un detalle: el canal de eventos
   reemplaza el HTML de las secciones enteras, asi que sin reaplicar, el
   orden que elegiste se perderia solo a los pocos segundos y pareceria que
   no se guardo nada.

   Se escucha en el contenedor y no en cada tarjeta (delegacion), por el
   mismo motivo: las tarjetas se destruyen y se vuelven a crear, y los
   listeners puestos sobre ellas se irian con ellas.
   ------------------------------------------------------------------ */
(function(){{
  var CLAVE_ORDEN='securecenter_orden';
  var cont=document.getElementById('secciones');
  if(!cont)return;
  var arrastrando=null;

  function leerOrden(){{
    try{{var g=localStorage.getItem(CLAVE_ORDEN);return g?JSON.parse(g):null;}}
    catch(e){{return null;}}
  }}
  function guardarOrden(){{
    var claves=[];
    cont.querySelectorAll('.project').forEach(function(p){{
      claves.push(p.getAttribute('data-proyecto'));
    }});
    try{{localStorage.setItem(CLAVE_ORDEN,JSON.stringify(claves));}}catch(e){{}}
  }}
  function aplicarOrden(){{
    var orden=leerOrden();
    if(!orden)return;
    orden.forEach(function(clave){{
      var p=cont.querySelector('.project[data-proyecto="'+clave+'"]');
      /* appendChild sobre un nodo que ya esta en el DOM lo MUEVE al final.
         Recorriendo el orden guardado de principio a fin, cada uno se va
         acomodando detras del anterior. Los proyectos que no esten en el
         orden guardado (uno nuevo) quedan primeros, que es lo que se quiere:
         algo que aparecio recien conviene que se vea. */
      if(p)cont.appendChild(p);
    }});
  }}
  window.aplicarOrdenGuardado=aplicarOrden;
  aplicarOrden();

  cont.addEventListener('dragstart',function(ev){{
    var agarre=ev.target.closest?ev.target.closest('.agarradero'):null;
    if(!agarre){{ev.preventDefault();return;}}
    arrastrando=agarre.closest('.project');
    if(!arrastrando)return;
    arrastrando.classList.add('arrastrando');
    ev.dataTransfer.effectAllowed='move';
    /* Firefox no dispara el drag si no se setea algo en dataTransfer. */
    try{{ev.dataTransfer.setData('text/plain','');}}catch(e){{}}
  }});

  cont.addEventListener('dragover',function(ev){{
    if(!arrastrando)return;
    ev.preventDefault();
    var sobre=ev.target.closest?ev.target.closest('.project'):null;
    if(!sobre||sobre===arrastrando)return;
    cont.querySelectorAll('.project.destino').forEach(function(p){{
      p.classList.remove('destino');
    }});
    sobre.classList.add('destino');
    /* Se compara con la MITAD de la tarjeta de destino para decidir si va
       antes o despues. Sin eso, arrastrar hacia abajo se siente al reves. */
    var caja=sobre.getBoundingClientRect();
    var mitad=caja.top+caja.height/2;
    if(ev.clientY<mitad)cont.insertBefore(arrastrando,sobre);
    else cont.insertBefore(arrastrando,sobre.nextSibling);
  }});

  function terminar(){{
    if(!arrastrando)return;
    arrastrando.classList.remove('arrastrando');
    cont.querySelectorAll('.project.destino').forEach(function(p){{
      p.classList.remove('destino');
    }});
    arrastrando=null;
    guardarOrden();
  }}
  cont.addEventListener('drop',function(ev){{ev.preventDefault();terminar();}});
  cont.addEventListener('dragend',terminar);
}})();
</script>
</body></html>"""
        body = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _project_section(self, spec, projects, estado_key: str) -> str:
        project = projects[spec.key]
        port = {
            "proxy": self.orchestrator.cfg.ports.proxy_dashboard,
            "dns": self.orchestrator.cfg.ports.dns_dashboard,
            "vpn": self.orchestrator.cfg.ports.vpn_dashboard,
            "hips": self.orchestrator.cfg.ports.hips_dashboard,
            "intel": self.orchestrator.cfg.ports.intel_dashboard,
        }[spec.key]
        alive = estado_key != APAGADO
        estado, color = {
            ACTIVO: ("corriendo", "#7bd88f"),
            PARCIAL: ("proceso arriba, sin conectar", "#e0b341"),
            APAGADO: ("apagado", "#9aa0a6"),
        }.get(estado_key, ("apagado", "#9aa0a6"))
        if not project.found:
            body = "<p class='warn'>No encontrado en el disco (revisá config/config.yaml).</p>"
        else:
            link = (
                f"<a href='http://127.0.0.1:{port}{spec.dashboard_path}' target='_blank'>abrir su dashboard &#8599;</a>"
                if alive else "<span style='color:#9aa0a6'>su dashboard abre cuando está corriendo</span>"
            )
            start_label = (
                f"Encender {spec.display_name} (todo en uno)"
                if spec.key == "vpn"
                else f"Encender {spec.display_name}"
            )
            stop_label = f"Apagar {spec.display_name}"
            # Ojo: el parámetro va en un input OCULTO, no en la URL del action.
            # Un formulario GET de HTML descarta la query string del action y la
            # reemplaza por sus propios campos; por eso '/stop-one?p=proxy' no
            # mandaba nunca el p y el botón "no hacía nada".
            body = (
                f"<div style='margin:0.5rem 0; display:flex; gap:0.5rem; align-items:center; flex-wrap:wrap'>"
                f"<form method='post' action='/start-one'>"
                f"<input type='hidden' name='p' value='{spec.key}'>"
                f"<button class='ok-btn' type='submit'>{start_label}</button></form>"
                f"<form method='post' action='/stop-one' "
                f"onsubmit=\"return confirm('¿Seguro que querés apagar {spec.display_name}?')\">"
                f"<input type='hidden' name='p' value='{spec.key}'>"
                f"<button class='danger-btn' type='submit'>{stop_label}</button></form>"
                f"<span>{link}</span></div>"
            )
        # `data-proyecto` es lo que le permite al JavaScript guardar el orden
        # en que los dejaste. El agarradero (los seis puntos) es lo ÚNICO
        # arrastrable: si lo fuera la tarjeta entera, seleccionar texto o
        # apretar un botón empezaría a arrastrar sin querer.
        return (
            f"<div class='project' data-proyecto='{spec.key}'><div class='head'>"
            f"<h2><span class='agarradero' draggable='true' "
            f"title='Arrastrá para cambiar el orden'>&#8942;&#8942;</span>"
            f"{spec.display_name} <span style='font-size:0.8rem;color:#9aa0a6'>· {spec.role}</span></h2>"
            f"<span style='color:{color}'>&#9679; {estado}</span></div>{body}</div>"
        )


def build_dashboard_server(host, port, orchestrator, logger_db) -> ThreadingHTTPServer:
    handler = type(
        "InjectedHandler", (DashboardRequestHandler,),
        {"orchestrator": orchestrator, "logger_db": logger_db},
    )
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server
