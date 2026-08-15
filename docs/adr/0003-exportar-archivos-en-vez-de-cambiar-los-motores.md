# ADR 0003: Exportar archivos en vez de cambiar los motores de filtrado

Fecha: 2026-08-05
Estado: aceptada

## El problema

Centralizar los feeds en Secure-Intel deja una pregunta abierta: ¿cómo llegan
esos datos a SecureProxy y a SecureDNS?

La respuesta "correcta" de manual sería que cada uno importe la librería y
consulte la base en vez de leer archivos. Es más limpio, saca una capa
intermedia y aprovecha todo lo que la base sabe y el archivo no.

## Por qué no se hizo eso

Porque el motor de filtrado de cada uno **anda, está probado y está en el
camino de cada conexión**. `FilterEngine` en SecureProxy y el resolutor en
SecureDNS son las piezas más calientes de los dos proyectos: si se rompen, no
se rompe una pantalla, se rompe la navegación de la máquina.

Y el cambio no era necesario para el objetivo. Lo que había que arreglar era
que la URL de un feed viviera en dos lugares. Eso se arregla con que los
archivos se **generen** desde un solo lado, sin tocar quién los lee.

## La decisión

Secure-Intel escribe los mismos archivos de texto que los dos proyectos ya
leían, en el mismo formato y en el mismo lugar. Ni una línea de los motores de
filtrado cambia.

Cada proyecto gana un `intel_puente.py` que, si encuentra Secure-Intel entre
las carpetas hermanas, le pide que baje y exporte. Si no lo encuentra, sigue
con su propio código de descarga, que quedó intacto.

## El detalle que casi se pierde

SecureProxy lee una lista pelada, pero **SecureDNS lee un archivo con marcas
`# categoria: malware` antes de cada bloque**, y las usa para saber de qué es
cada dominio y mostrarlo en su panel.

Exportarle una lista plana no le habría roto el bloqueo: los dominios seguían
ahí y se seguían bloqueando. Le habría apagado las categorías en silencio,
todo pasaría a figurar sin categoría, y nadie entendería por qué. Es
exactamente el tipo de detalle que se pierde en una migración apurada, y por
eso la tabla de exportaciones lleva el formato de cada destino y hay un test
por cada uno.

## Cuándo revisar esta decisión

Cuando alguna de las dos herramientas necesite algo que el archivo no puede
expresar: de qué fuente vino cada entrada, cuántas fuentes coinciden, o
buscar una IP por rango. Ahí sí vale la pena tocar el motor, porque el cambio
compra algo. Hoy no compraba nada más que prolijidad.

## Las consecuencias

**Buena.** La migración es reversible: borrás la carpeta de Secure-Intel y
todo vuelve a funcionar como antes, solo.

**Mala, y asumida.** Los datos quedan duplicados: están en la base y también
en los archivos exportados. Es espacio en disco a cambio de no tocar código
que anda, y a esta escala el espacio no es el problema.
