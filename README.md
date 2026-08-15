# Secure-Intel

Baja los feeds públicos de amenazas **una sola vez** y los deja en una base que
leen SecureProxy, SecureDNS y SecureHIPS.

Se enciende y se apaga desde SecureCenter como los demás, y su panel vive en
el puerto 8893.

> **Que esto esté apagado NO te deja sin protección.** Los feeds que ya bajó
> siguen en la base y en los archivos exportados, y las otras tres
> herramientas los leen igual. Lo único que se pierde estando apagado es que
> los datos se pongan al día solos. Vale la pena tenerlo claro, porque ahora
> que tiene una tarjeta que puede decir "apagado" al lado de las otras cinco,
> la lectura natural es "me falta algo", y no es así.

![El panel](docs/img/panel.png)

El panel contesta una sola pregunta, que es la que nadie más contesta: **¿hace
cuánto que cada feed no se actualiza?** Un feed que hace tres semanas que no
puede bajar se parece muchísimo a uno que anda. Las listas siguen ahí, los
bloqueos siguen funcionando, y todo el stack sigue diciendo que te protege,
con datos viejos. Al principio esto no tenía panel justamente por no ver eso;
ver [ADR 0004](docs/adr/0004-que-si-tiene-estado-para-mirar.md).

## Qué problema resuelve

Antes de esto, la URL de URLhaus estaba escrita en dos lugares:
`secure-proxy/scripts/update_blocklist.py` y
`secure-dns/scripts/update_blocklist.py`. Igual OpenPhish. Y las dos bases de
db-ip (país y ASN) estaban en los dos también. O sea: los mismos archivos se
bajaban dos veces, cada uno a su carpeta.

El día que abuse.ch cambie una URL, arreglás uno, verificás que anda, y el
otro se queda bajando un 404 en silencio. El archivo viejo sigue ahí, el panel
sigue diciendo que hay 40.000 reglas, y nadie se entera hasta que pasa algo.

**Esto no mejora el rendimiento. Mejora el mantenimiento**, que es la clase de
mejora que se nota recién cuando algo se rompe.

## Qué hace

Baja seis fuentes y las deja en `data/intel.db`:

| Fuente | Qué trae | Tipo |
|---|---|---|
| URLhaus (abuse.ch) | dominios que reparten malware ahora mismo | dominios |
| OpenPhish | dominios de campañas de phishing activas | dominios |
| Feodo Tracker (abuse.ch) | servidores de comando y control de botnets | IPs |
| FireHOL nivel 1 | rangos de spam, malware y hosting a prueba de denuncias | rangos |
| TOR | nodos de salida de la red TOR | IPs |
| StevenBlack | publicidad y rastreadores (opcional, no se baja por defecto) | dominios |

Más las bases de país y ASN de DB-IP, con `scripts/actualizar_geoip.py`.

Después de bajarlas, escribe los archivos de texto que SecureProxy y SecureDNS
ya venían leyendo, cada uno en su formato. Eso es lo que hace que la migración
no toque una línea del motor de filtrado de ninguno de los dos.


## Feeds congelados: la falla que nadie ve

Hay dos formas de que la inteligencia quede vieja, y solo una era visible.

La primera es que el feed **no se pueda bajar**. Eso siempre se vio: la fecha
de la última descarga queda atrás y el panel lo marca.

La segunda es peor: el feed **se baja perfecto y trae siempre lo mismo**.
Contesta 200, se descarga entero, se valida bien, y devuelve exactamente los
mismos bytes hace diez días. En el panel figuraba como "actualizado hace 14
minutos", y la inteligencia estaba detenida.

Ahora se guarda un SHA-256 del archivo crudo y la fecha del **último cambio
real**. La tabla tiene dos columnas separadas, "última bajada" y "último
cambio real", y cuando la segunda se atrasa demasiado la fuente pasa a crítica
con el motivo escrito: *"se baja bien pero su contenido no cambia hace 10
días"*.

Un detalle de implementación que importa: cuando el contenido **no** cambia, la
fecha del último cambio no se pisa. Pisarla borraría el único dato que permite
decir "hace diez días".

Feodo Tracker es la excepción: puede pasar días sin C2 nuevos y entregar el
mismo contenido legítimamente. Se sigue vigilando que la descarga responda;
la falta de novedades se muestra, pero por sí sola no vuelve crítica la fuente.

## Tres estados, y umbrales por feed

`fresca`, `vieja` y `crítica`, en vez de "actualizado / desactualizado". Y los
umbrales son **de cada fuente**, no uno solo para todas: URLhaus publica varias
veces por día y a las 24 horas ya es una anomalía, mientras que la lista de
publicidad se actualiza mucho más lento y a los tres días está perfecta. Con un
umbral único, o marcás en rojo algo que está bien, o dejás pasar un feed
congelado hace una semana.

## Historial de actualizaciones

Cada intento queda registrado, salga bien o mal, con cuántas entradas había
antes, cuántas quedaron y la diferencia. Contesta lo que el estado actual no
puede: **desde cuándo** viene fallando algo, y si un feed viene creciendo o
encogiendo de a poco. Se conservan las últimas 2.000 filas.


## Buscador de indicadores

![Buscador](docs/img/buscador.png)

Ponés una IP, un dominio o un rango y te dice **todo lo que se sabe**: en qué
fuentes figura, con qué categoría, desde cuándo lo vemos acá y en qué estado
está cada fuente que lo menciona. Para una IP suma el país, el proveedor y el
ASN desde la base de GeoIP, y si es un nodo de salida de TOR lo dice aparte,
marcado como dato y no como veredicto.

**El tipo se detecta solo.** Pedirle al que investiga que aclare si lo que
escribió es una IP o un dominio sería pedirle que clasifique justo lo que vino
a averiguar. Además cada uno se busca distinto: la IP por rango, el dominio
por sus dominios padre.

**Que algo NO figure también es una respuesta**, y está redactada con cuidado:
dice que ninguna de las listas lo menciona, y aclara que eso **no quiere decir
que sea seguro**. Un panel que insinúe lo contrario es peor que uno que no
conteste.

**La primera aparición no se resetea.** Antes, cada actualización de un feed
borraba y reinsertaba sus indicadores, así que "desde cuándo lo vemos" habría
valido siempre "hoy". Ahora se conserva, y es el dato que separa un dominio
que apareció esta mañana de uno que viene figurando hace tres semanas.

Sin escribir nada, el buscador ofrece **explorar por fuente**: cuántos
indicadores tiene cada una y navegarlos con un filtro de texto. La tabla dice
cuántos de cuántos se están mostrando, porque una tabla recortada en silencio
se lee como "esto es todo lo que hay".


## Agregar tus propias fuentes

Dos formas, según de dónde salgan los datos.

**Un feed con URL**, en `config.yaml`:

```yaml
fuentes:
  propias:
    - nombre: "Bloqueados de la facultad"
      url: "https://ejemplo.edu.ar/bloqueados.txt"
      formato: "lineas"      # hostfile | urls | lineas
      tipo: "ip"             # dominio | ip | rango
      categoria: "propia"
```

**Una lista tuya sin URL**: un archivo de texto en `data/propias/`. El nombre
dice qué contiene: `ip_facultad.txt`, `dominio_bloqueados.txt`,
`rango_vetados.txt`. Es más simple que un formulario y no hay nada que se
pueda escribir mal.

Tres decisiones que importan:

**La URL tiene que ser http o https.** Sin ese chequeo,
`file:///C:/Windows/...` sería una URL perfectamente válida para la librería
de descarga, y alguien podría hacer que la herramienta lea un archivo de tu
disco y lo publique como si fuera inteligencia de amenazas.

**No se puede pisar una fuente del código.** Si se pudiera, un config mal
escrito reemplazaría URLhaus por otra cosa sin que nadie lo note.

**Todo pasa por la misma validación.** Tus listas se someten al mismo control
de formato, al mismo umbral de encogimiento y al mismo historial que los feeds
de internet. Una lista tuya mal escrita falla tan ruidosamente como un feed
remoto corrupto, que es exactamente lo que querés. La única diferencia son los
umbrales de frescura: un archivo local no envejece, porque no depende de que
un servidor de afuera siga publicando.

Y una definición rota se avisa y se saltea, nunca corta la actualización: un
typo en una fuente tuya no puede dejar sin bajar a las otras seis.

## Qué NO hace

- **No decide nada.** No bloquea, no alerta, no puntúa. Junta datos y los deja
  disponibles; qué hacer con ellos lo decide cada herramienta.
- **No mira tu tráfico.** No ve una sola conexión: baja archivos de internet y los deja disponibles. Que esté apagado no te deja sin protección.
- **No consulta APIs con clave.** AbuseIPDB sigue siendo de SecureProxy, que
  es el que tiene la clave y la caché. Meterlo acá obligaría a este proyecto a
  tener un `.env`, y hoy no tiene ninguno.
- **No reemplaza las listas manuales de nadie.** El `blocklist.txt` que editás
  a mano en SecureProxy y en SecureDNS sigue siendo tuyo y no se toca.

## Instalación

Cloná el repo **al lado** de los demás:

```
carpeta/
  secure-proxy/
  secure-dns/
  secure-hips/
  secure-intel/     <- acá
```

```bash
pip install -r requirements.txt
python scripts/actualizar.py --forzar   # la primera bajada, a mano
python scripts/run_intel.py             # el panel, y que se actualice solo
```

O usá `SecureIntel.bat`, que tiene el menú de siempre: encender, apagar, ver
estado, actualizar los feeds a mano y activar el inicio con Windows.

Desde SecureCenter tampoco hace falta nada de esto: la opción "Encender
núcleo" ya lo levanta junto con los otros tres.

> **El venv no es opcional.** SecureCenter arranca cada proyecto con el Python
> de su propio entorno virtual. Si no lo creaste, no va a poder encender
> Secure-Intel y te lo va a decir con el comando exacto para arreglarlo. A
> diferencia de los otros `.bat` de la suite, este **no pide permisos de
> administrador**: Secure-Intel no toca el firewall, ni el proxy, ni el DNS
> del sistema. Baja archivos públicos a su propia carpeta.

No hay que configurar ninguna ruta: los proyectos hermanos se buscan solos
entre las carpetas de al lado, igual que hacen SecureHIPS y SecureCenter.

Y no hay `.env`. Todas las fuentes son públicas y ninguna pide clave.

## Cómo se usa desde otro proyecto

```python
from secureintel import Intel

intel = Intel()                       # busca data/intel.db solo

for hallazgo in intel.dominio("login.ejemplo.com"):
    print(hallazgo["fuente"], hallazgo["categoria"])

for hallazgo in intel.ip("203.0.113.5"):
    print(hallazgo["fuente"], hallazgo["valor"])

intel.es_tor("185.220.101.7")
intel.estado()                        # cómo salió cada fuente y hace cuánto
```

Tres detalles del diseño de lectura:

**Devuelve una lista, no un veredicto.** Que un dominio esté en URLhaus **y**
en OpenPhish es más información que estar en una sola, y quien consulta tiene
que poder verlo. Decidir qué hacer con eso no es tarea de esta librería.

**El subdominio matchea con el dominio del feed.** `login.ejemplo.com`
encuentra a `ejemplo.com`, porque los feeds publican el dominio del sitio y no
cada subdominio que se le ocurra a quien lo administra. Nunca se llega al TLD
suelto: bloquear `com` sería catastrófico.

**TOR se pregunta aparte.** Que una IP sea un nodo de salida de TOR no la hace
maliciosa. Es información, no un veredicto, y por eso tiene su propia pregunta
en vez de venir mezclada con el resto.

## La base es de solo lectura para todos menos uno

Escribe `scripts/actualizar.py`. Nadie más.

Los demás abren con `mode=ro`, que es una garantía del driver de SQLite y no
una promesa nuestra: con esa URI el motor rechaza cualquier escritura aunque
el código tuviera un bug. Es la misma decisión que ya usa SecureHIPS para leer
las bases de sus hermanos.

Y si la base no existe, `Intel()` se construye igual y todo contesta "no sé".
Que falte Secure-Intel no puede romper a los que lo usan.

## Cómo quedó la migración

SecureProxy y SecureDNS **no cambiaron su motor de filtrado**. Siguen leyendo
los mismos archivos de texto, en el mismo formato y en el mismo lugar. Lo
único que cambia es de dónde salen esos bytes.

Cada uno tiene ahora un `intel_puente.py` que, si encuentra Secure-Intel al
lado, le pide que baje y exporte. Si no lo encuentra, o si Secure-Intel no
pudo con ninguna fuente, sigue el camino de siempre: su propio código de
descarga, que quedó intacto.

Por qué no se cambió el motor: porque anda, está probado y está en el camino
de cada conexión. El objetivo era que la URL de un feed viva en un solo lugar,
y eso ya se cumple. Ver
[ADR 0003](docs/adr/0003-exportar-archivos-en-vez-de-cambiar-los-motores.md).

## Qué pasa cuando algo sale mal

Este proyecto baja archivos de internet y los usa para bloquear tráfico, así
que las cosas que salen mal importan más que las que salen bien:

- **Una fuente caída no toca lo que ya estaba.** Se anota la falla y se dejan
  los datos anteriores. Cinco fuentes no se pueden quedar sin actualizar
  porque una se cayó.
- **Un 200 no quiere decir que llegó lo que pedimos.** Un portal cautivo de
  wifi contesta 200 con HTML. Sin defensa, el parser saca basura tipo
  `bgcolor="white">`, la lista buena se sobreescribe con tres líneas, y el
  panel informa "OK, 3 reglas". Cada entrada tiene que tener forma de lo que
  se esperaba, o se tira.
- **Una lista no puede encoger a menos de la mitad de golpe.** Los feeds
  crecen y encogen todo el tiempo, pero pasar de 40.000 entradas a 3 no es que
  el feed encogió.
- **Nunca se exporta un archivo vacío.** Dejar uno vacío apagaría el bloqueo
  del otro proyecto en silencio.
- **Las escrituras son atómicas.** Los otros proyectos recargan estos archivos
  cada 15 segundos desde otro hilo; con un `open(w)` normal hay una ventana en
  la que la lista se lee vacía, y en esa ventana pasa tráfico que debería
  bloquearse.
- **`estado()` muestra hace cuánto actualizó cada fuente.** Un feed viejo se
  parece mucho a un feed que anda, hasta que no.

## Las descargas nunca salen por el proxy del sistema

Cuando el núcleo de la suite está prendido, el proxy del sistema es
SecureProxy. Bajar las listas a través de él sería que el proxy se filtre a sí
mismo mientras se actualiza, con el detalle divertido de que si una lista
bloqueara el dominio del feed, el feed no podría actualizarse nunca más.
`trust_env=False` corta eso.

## Configuración

Todo en `config/config.yaml`.

- `base.ruta`: dónde vive la base (default `data/intel.db`).
- `fuentes.solo`: lista de nombres a bajar. Vacío = todas las no opcionales.
- `fuentes.incluir_opcionales`: si baja también StevenBlack (default `false`).
- `fuentes.horas_entre_bajadas`: cada cuánto se vuelve a bajar una fuente que
  ya salió bien (default 6). Bajarlas cada media hora es gastar ancho de banda
  de un servicio gratuito sin ganar nada.
- `exportar.habilitado`: si escribe los archivos de los otros proyectos
  (default `true`).
- `exportar.proxy` / `exportar.dns`: rutas a esos proyectos. Vacío = buscarlos
  solos entre las carpetas hermanas.
- `dashboard.host` / `dashboard.port`: default `127.0.0.1:8893`. El puerto está
  elegido para no chocar con el resto (8888/8889 SecureProxy, 8890 SecureDNS,
  8891 SecureVPN, 8892 SecureHIPS, 8899 SecureCenter), y hay un test.
- `dashboard.horas_entre_actualizaciones`: cada cuánto vuelve a bajar solo
  mientras el proceso está prendido (default 6).
- `dashboard.actualizar_al_arrancar`: si intenta actualizar apenas arranca
  (default `true`). Respeta el intervalo mínimo, así que prender y apagar el
  núcleo cinco veces en una tarde no baja seis feeds cinco veces.

## Tests

```bash
pytest tests/ -q
```

Ningún test sale a internet: las descargas se reemplazan por respuestas
fabricadas. Un test que dependiera de que abuse.ch esté arriba fallaría en el
CI por razones que no tienen nada que ver con el código.

## Decisiones documentadas

- [ADR 0001: Una librería, no un servicio](docs/adr/0001-una-libreria-no-un-servicio.md) (reemplazada por la 0004)
- [ADR 0002: SQLite y no seis archivos de texto](docs/adr/0002-sqlite-y-no-archivos-de-texto.md)
- [ADR 0003: Exportar archivos en vez de cambiar los motores de filtrado](docs/adr/0003-exportar-archivos-en-vez-de-cambiar-los-motores.md)
- [ADR 0004: Sí tiene estado para mirar, así que va con panel y proceso](docs/adr/0004-que-si-tiene-estado-para-mirar.md)

## Licencia

MIT. Ver [LICENSE](LICENSE).
