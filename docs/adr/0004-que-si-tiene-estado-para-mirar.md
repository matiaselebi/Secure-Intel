# ADR 0004: Sí tiene estado para mirar, así que va con panel y proceso

Fecha: 2026-08-05
Estado: aceptada
Reemplaza a: [ADR 0001](0001-una-libreria-no-un-servicio.md)

## Qué decía el ADR 0001

Que Secure-Intel era una librería sin panel ni proceso, y el argumento
principal era este: *"un panel existe para contestar «¿qué está pasando
ahora?». Acá no pasa nada ahora: se baja, se escribe y se termina"*.

## Por qué estaba mal

Porque confundía "no tiene actividad continua" con "no tiene estado". Son
cosas distintas, y la segunda es la que decide si hace falta una pantalla.

Secure-Intel tiene un estado, y es **el más peligroso de toda la suite**: qué
fuente actualizó, cuándo, y cuál viene fallando. Un feed que hace tres semanas
que no puede bajar se parece muchísimo a un feed que anda. Las listas siguen
en su lugar, los bloqueos siguen funcionando, y SecureProxy, SecureDNS y
SecureHIPS siguen diciendo que están protegiendo. Con datos de hace tres
semanas, que en amenazas es una eternidad.

El ADR 0001 dejaba ese estado accesible solo llamando a `estado()` desde
código. O sea: visible para quien ya sospechaba que había un problema. Que es
exactamente al revés de para qué sirve un panel.

## Los otros argumentos, revisados

**"Un proceso más es un proceso más que se puede colgar."** Sigue siendo
cierto, pero el proceso de Secure-Intel es el más inofensivo de los seis: no
está en el camino de ninguna conexión, no toca el firewall, no cambia ninguna
configuración del sistema. Si se cuelga, no se cae nada. Comparado con eso, no
poder ver que hace tres semanas no actualiza es un riesgo peor.

**"Que sea librería obliga a que la API de lectura sea buena."** Este seguía
siendo un buen argumento, y por eso **no cambia**: las consultas siguen siendo
lecturas directas al SQLite local, no llamadas HTTP. El proceso sirve el panel
y actualiza cada tantas horas. Nadie consulta a Secure-Intel por red para
decidir si bloquea una conexión, y eso sigue siendo deliberado.

## La decisión

Secure-Intel pasa a tener `scripts/run_intel.py`, `scripts/stop_intel.py` y un
panel en el puerto 8893. Entra al núcleo de SecureCenter, se enciende y se
apaga como los demás, y aparece en "Ver estado" del `.bat`.

## Lo que hay que decir en voz alta

**Que Secure-Intel esté apagado NO deja a nadie sin protección.** Los datos que
bajó siguen en la base y en los archivos exportados, y las otras tres
herramientas los leen igual. Lo único que se pierde estando apagado es que los
datos se pongan al día solos.

Eso lo dice el panel, lo dice la consola al arrancar y lo dice el `.bat` al
apagar los dashboards. Es importante que quede claro en los tres lados, porque
ahora que tiene una tarjeta que puede decir "apagado" al lado de las otras
cinco, la lectura natural es "me falta protección", y no es así.

## La lección, que vale para el resto de la suite

El criterio para darle panel a algo no es si tiene actividad continua. Es si
tiene un estado que, estando mal, no se nota. Secure-Intel era el ejemplo más
claro de eso en todo el stack y casi se queda sin pantalla por un argumento
que sonaba bien.
