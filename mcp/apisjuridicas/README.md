# MCP de APIs juridicas

Servidor MCP por stdio, solo con la biblioteca estandar de Python. Incorpora las APIs del catalogo
[public-apis/public-apis](https://github.com/public-apis/public-apis) utiles para un despacho juridico
mexicano y para un organo jurisdiccional. Agrega calculo local de dias inhabiles y plazos.

## Herramientas

| Herramienta | Sale a internet | Clave | Que hace |
| --- | :---: | --- | --- |
| `catalogo` | No | No | Lista las 33 APIs incorporadas: categoria, clave, uso juridico, que dato sale del equipo y que herramienta las usa |
| `dias_inhabiles` | No | No | Dias inhabiles del año: art. 19 Ley de Amparo o art. 74 LFT, mas acuerdos que usted indique |
| `computar_plazo` | No | No | Ultimo dia de un plazo en dias habiles desde que surte efectos la notificacion (art. 18 Ley de Amparo) |
| `ocr` | Solo si lo autoriza | Opcional | Texto de PDF o imagen con `pdftotext` y `tesseract` locales; OCR.Space solo con `permitir_envio_externo=true` |
| `hash_archivo` | No | No | SHA-256 de un archivo para consultarlo en VirusTotal sin subirlo |
| `festivos` | Si (año) | No | Feriados oficiales por Nager.Date, solo para cotejo |
| `codigo_postal` | Si (CP) | No | Colonias, municipio y estado (SEPOMEX) |
| `tipo_cambio` | Si (moneda) | No | Tipo de cambio de referencia (Currency-api), no oficial |
| `whois` | Si (dominio) | No | Registro del dominio por RDAP |
| `datos_abiertos_mx` | Si (busqueda) | No | Conjuntos de datos de datos.gob.mx |
| `boe_legislacion` | Si (busqueda) | No | Legislacion consolidada del BOE, para derecho comparado |
| `banxico_tipo_cambio` | Si (fechas) | `BANXICO_TOKEN` | Tipo de cambio oficial de Banxico, serie para solventar obligaciones o FIX |
| `inegi_indicador` | Si (indicador) | `INEGI_TOKEN` | Series de INEGI, por ejemplo el INPC |
| `sanciones` | Si (nombre) | `OPENSANCTIONS_API_KEY` | Listas de sanciones y PEP |
| `virustotal` | Si (URL o hash) | `VIRUSTOTAL_API_KEY` | Reputacion de una liga o de un archivo por su hash |
| `urlscan_buscar` | Si (dominio) | `URLSCAN_API_KEY` | Escaneos previos de un dominio; no envia escaneos nuevos |
| `ip2whois` | Si (dominio) | `IP2WHOIS_API_KEY` | WHOIS con titular y antiguedad |
| `traducir` | Si (texto completo) | `LIBRETRANSLATE_API_KEY` o `LIBRETRANSLATE_URL` | Traduccion; exige `permitir_envio_externo=true` |

Las herramientas con clave solo aparecen cuando la variable de entorno existe.

Las APIs del catalogo sin cliente quedan como referencia en `catalogo`, con su enlace a la documentacion:
iLovePDF, FynePDF, KaijuConverter, makesPDF, DocSpring, PandaDoc, Postali, Apimetro, caldays,
Calendarific, HolidayExplore, Exchangerate.host, AllRatesToday, Audexum, Speak AI, BRAINIALL, Langbly,
SecurityTrails y Global law. Casi todas reciben el documento o el audio completo, o son de pago.

## Confidencialidad

Ninguna herramienta envia el contenido de un documento a terceros salvo con `permitir_envio_externo=true`.
Las consultas por URL, dominio, nombre o codigo postal si salen a internet.

Marco aplicable, a revisar en cada caso:
- **Despacho:** Ley Federal de Protección de Datos Personales en Posesión de los Particulares.
- **Organo jurisdiccional:** Ley General de Protección de Datos Personales en Posesión de Sujetos Obligados.
- **Causas penales:** art. 15 del Código Nacional de Procedimientos Penales.

## Advertencia sobre plazos

`dias_inhabiles` y `computar_plazo` aplican solo la ley:
- art. 19 de la Ley de Amparo, o
- art. 74 de la Ley Federal del Trabajo como base para otras materias.

Los periodos vacacionales y los dias que se declaren inhabiles por acuerdo se capturan en
`dias_adicionales` y `periodos_suspension`. Los emite el organo de administracion judicial en el ambito
federal y el Tribunal Superior de Justicia del Estado en el fuero comun.

La fecha en que surte efectos la notificacion la determina usted:
- **Amparo:** art. 31 de la Ley de Amparo.
- **Otras materias:** la ley procesal aplicable.

Es un calculo de apoyo. No compute un plazo fatal solo con esta herramienta.

## Conexion

Instalado como plugin, el servidor arranca con el plugin. Las claves son opciones del plugin y se
guardan en almacenamiento seguro. Registro manual:

```bash
claude mcp add --scope user apisjuridicas -- python3 /ruta/a/Claude-BugHunter/mcp/apisjuridicas/server.py
```

Para OCR local de PDF escaneados instale `tesseract-ocr`, `tesseract-ocr-spa` y `poppler-utils`.

## Pruebas

```bash
python3 -m unittest tests/testapisjuridicas.py
```

Las pruebas no usan red. Los endpoints de datos.gob.mx, SEPOMEX (IcaliaLabs), BOE, INEGI y Banxico se
programaron segun su documentacion publica. No se probaron en vivo porque la red del entorno de
desarrollo los bloqueaba. Si alguno cambio de direccion, `SEPOMEX_URL` y `DATOSGOBMX_URL` permiten
apuntar a otra.
