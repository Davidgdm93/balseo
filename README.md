# Balseo

App web instalable que funciona sin conexión.

## Publicar datos

- La fuente es la base de datos privada del artefacto Balseo en Claude. Primero se cambia allí y luego se publica aquí.
- `tools/preparar.mjs` genera `data/flights.json` y `data/rosters.json` a partir de esas colecciones.
- `data/rosters.json` va siempre cifrado con el código público guardado en `data/codigo-publico.txt`. Nunca subir rosters, nombres ni etiquetas sin cifrar.
- Las etiquetas de los extras se pasan en la variable `LABELS`.
- Viajes personales: campo `viajes` del perfil (`p1` o `p2`) en la colección rosters, `{"AAAA-MM-DD":"SDR"}`. Se suman a lo que ponga el roster ese día y salen en naranja.
- Lo que se gana cada día de vuelo: campo `tarifa` del perfil en la colección rosters, `{"hv":…,"nf":…,"dieta":…}` (hora de vuelo, factor nocturno y dieta, los mismos importes que usa Pre nómina). Si cambia el convenio, cambiarlo también ahí. Sin ese campo no sale el importe. Nunca escribir los importes en el repositorio.

## Publicar una versión nueva de la app

Subir el número en `VERSION` (`app.js`) y en `V` (`sw.js`): sin eso, los móviles siguen con la versión guardada.

## Volver al diseño anterior

La rama `version-1.1.1` guarda la app antes del rediseño 2.0. La rama `version-2.0.0` guarda el rediseño en blanco y negro. Para volver: recuperar de ella `index.html`, `styles.css`, `app.js` y `sw.js`, y poner en `VERSION` y `V` un número más alto que el publicado. No tocar `data/`.
