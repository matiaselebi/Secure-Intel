# ADR 0001: Una librería, no un servicio

Fecha: 2026-08-05
Estado: **reemplazada** por [ADR 0004](0004-que-si-tiene-estado-para-mirar.md)

> Esta decisión se revirtió. El argumento de que "no tiene estado que mirar"
> era falso: tiene el estado más peligroso de la suite, que es un feed que
> hace tres semanas que no actualiza y se parece a uno que anda. Se deja el
> texto original abajo porque el razonamiento equivocado es parte de la
> historia, y el ADR 0004 explica exactamente en qué se erró.

## El problema

Todos los proyectos de la suite se parecen: tienen un `run_algo.py`, un panel
en su puerto, un `.bat` y una tarjeta en SecureCenter. Al armar Secure-Intel la
tentación era seguir el molde, porque el molde ya está y funciona.

## La decisión

**No.** Secure-Intel es una librería más un script de actualización. Sin
panel, sin puerto, sin proceso que se quede corriendo, y sin tarjeta en
SecureCenter.

## Por qué

**No tiene estado que mirar.** Un panel existe para contestar "¿qué está
pasando ahora?". Acá no pasa nada ahora: se baja, se escribe y se termina. Lo
único que alguien querría ver es cuándo actualizó cada fuente, y eso lo
contesta `estado()` desde el panel del que pregunta, que es donde uno ya está
mirando cuando le importa.

**Un proceso más es un proceso más que se puede colgar.** SecureCenter ya
prende y apaga cuatro cosas. Sumar una quinta que la mayor parte del tiempo no
hace nada, solo para que baje archivos cada seis horas, agrega una forma de
fallar sin agregar ninguna capacidad.

**Que sea una librería obliga a que la API de lectura sea buena.** Si esto
fuera un servicio con un endpoint, la tentación sería que cada consulta pase
por HTTP, y de golpe SecureProxy no puede decidir si bloquear una conexión sin
esperar una respuesta de red. Leyendo un SQLite local, la consulta son
microsegundos y no puede fallar por red.

## Las consecuencias

Hay que decir en el README, arriba de todo, que esto no se corre solo. Es la
excepción de la suite y alguien que venga del resto de los proyectos va a
buscar el botón de encendido.

A cambio: no hay un puerto más que asegurar, no hay un proceso más que
monitorear, y no hay una tarjeta más en SecureCenter que diga "apagado" de
forma permanente y preocupe sin motivo.
