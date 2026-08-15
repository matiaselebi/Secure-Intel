# ADR 0002: SQLite y no seis archivos de texto

Fecha: 2026-08-05
Estado: aceptada

## El problema

Lo que había eran archivos de texto, uno por lista, y funcionaban. La pregunta
no era si andaban, era si convenía seguir así al centralizarlos.

## Lo que un archivo de texto no puede contestar

Con una lista de dominios pelada, tres preguntas quedan sin respuesta:

1. **¿De qué fuente vino este dominio?** Si `ejemplo.com` está en la lista, no
   hay forma de saber si lo puso URLhaus o OpenPhish. Y eso es justo lo que
   uno quiere saber cuando algo se bloquea y parece un falso positivo.
2. **¿Cuándo se lo vio por última vez?** La fecha del archivo dice cuándo se
   bajó la lista entera, no cuándo apareció esa entrada.
3. **¿Coinciden dos fuentes?** Estar en tres listas distintas es una señal muy
   distinta a estar en una, y con archivos separados hay que abrir los tres y
   cruzarlos a mano cada vez.

Y una cuarta, que es la que decidió el asunto: **¿esta IP cae adentro de
alguno de los rangos de FireHOL?** Con un archivo de texto son unos tres mil
rangos para recorrer, uno por uno, en el camino de una conexión. Guardando el
rango como dos enteros con un índice, es una consulta.

## La decisión

Una base SQLite, `data/intel.db`, con tres tablas: `indicadores` (valor, tipo,
categoría, fuente, cuándo se vio), `rangos` (los CIDR precomputados a enteros)
y `fuentes` (cómo salió la última actualización de cada una).

## Los detalles que importan

**Un solo escritor.** `scripts/actualizar.py` y nadie más. Los otros abren con
`mode=ro`, que es una garantía del driver: SQLite rechaza la escritura aunque
el código tuviera un bug. Es la misma decisión que ya usa SecureHIPS para leer
las bases de sus hermanos.

**WAL.** Los otros proyectos leen esta base mientras se actualiza. Sin WAL,
una actualización de tres minutos les devuelve "database is locked" justo
cuando están decidiendo si bloquear una conexión.

**El reemplazo de una fuente es una transacción.** Borrar e insertar en dos
pasos sueltos deja una ventana en la que la fuente no tiene nada, y en esa
ventana una consulta contesta "no está en ninguna lista" para un dominio de
malware.

## Lo que no cambia

Los archivos de texto siguen existiendo: se generan desde acá. Ver
[ADR 0003](0003-exportar-archivos-en-vez-de-cambiar-los-motores.md).
