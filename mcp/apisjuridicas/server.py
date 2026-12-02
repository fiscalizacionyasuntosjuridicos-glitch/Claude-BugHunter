#!/usr/bin/env python3
"""
MCP de APIs juridicas para un despacho mexicano: stdio, solo biblioteca estandar.

Incorpora las APIs de https://github.com/public-apis/public-apis utiles para la practica
juridica en Mexico (Chihuahua) y añade calculo local de dias inhabiles y plazos.

Herramientas locales (no salen a internet):
  catalogo                 las APIs del catalogo con categoria, autenticacion, uso y riesgo
  dias_inhabiles           dias inhabiles de un año (art. 19 Ley de Amparo o art. 74 LFT)
  computar_plazo           vencimiento de un plazo en dias habiles (art. 18 Ley de Amparo)
  ocr                      texto de un PDF o imagen con pdftotext / tesseract locales;
                           OCR.Space solo si se autoriza expresamente el envio externo
  hash_archivo             SHA-256 de un archivo, para consultarlo sin subirlo

Herramientas en linea sin clave:
  festivos                 dias festivos oficiales via Nager.Date (cotejo, no computo)
  codigo_postal            colonias, municipio y estado de un CP (SEPOMEX)
  tipo_cambio              tipo de cambio de referencia (Currency-api, no oficial)
  whois                    registro de un dominio por RDAP (rdap.org)
  datos_abiertos_mx        busqueda de conjuntos en datos.gob.mx (API CKAN)
  boe_legislacion          legislacion consolidada del BOE (derecho comparado)

Herramientas en linea con clave (aparecen solo si la variable de entorno existe):
  banxico_tipo_cambio      tipo de cambio oficial de Banxico (SIE)           BANXICO_TOKEN
  inegi_indicador          indicador del Banco de Informacion de INEGI       INEGI_TOKEN
  sanciones                listas de sanciones y PEP (OpenSanctions)         OPENSANCTIONS_API_KEY
  virustotal               reputacion de una URL o de un hash (sin subir)    VIRUSTOTAL_API_KEY
  urlscan_buscar           escaneos publicos previos de un dominio           URLSCAN_API_KEY
  ip2whois                 WHOIS de un dominio (IP2WHOIS)                    IP2WHOIS_API_KEY
  traducir                 traduccion de texto (LibreTranslate)              LIBRETRANSLATE_API_KEY
                                                                             o LIBRETRANSLATE_URL

Regla de confidencialidad: ninguna herramienta envia el contenido de un documento a un tercero
sin el argumento permitir_envio_externo=true. Las consultas por URL, dominio, nombre o CP si
salen a internet; no las use con datos que no deban salir del despacho o del organo.

Registro manual en Claude Code:
  claude mcp add --scope user apisjuridicas -- python3 /ruta/a/Claude-BugHunter/mcp/apisjuridicas/server.py
Nada se escribe en stdout salvo mensajes del protocolo.
"""

import base64
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOLS = {"2025-06-18", "2025-03-26", "2024-11-05"}
SERVER_INFO = {"name": "apisjuridicas", "version": "1.0.0"}
TIMEOUT = 25
USER_AGENT = "apisjuridicas-mcp/1.0"
MAX_TEXT = 60000          # caracteres maximos devueltos por ocr
MAX_FILE = 50 * 1024 * 1024
MAX_PLAZO = 3650


class ToolError(Exception):
    """Un fallo que el usuario debe ver como resultado de la herramienta."""


class InvalidParams(Exception):
    """Parametros invalidos para un metodo existente (JSON-RPC -32602)."""


# ─── Catalogo ────────────────────────────────────────────────────────────────
# Fuente: README de public-apis/public-apis (rama master, revisado 2026-12-02), salvo las
# entradas con "fuera_de_public_apis": true, que se añadieron por ser la fuente oficial.
# "cliente": nombre de la herramienta de este servidor que la usa, o null si solo es referencia.
# "sale_info": que dato sale del equipo al usarla.

def _api(nombre, categoria, url, clave, uso, cliente=None, sale_info="", nota="", fuera=False):
    item = {"nombre": nombre, "categoria": categoria, "url": url, "requiere_clave": clave,
            "uso_juridico": uso, "cliente": cliente, "sale_info": sale_info}
    if nota:
        item["nota"] = nota
    if fuera:
        item["fuera_de_public_apis"] = True
    return item


CATALOGO = [
    # A. Datos de Mexico
    _api("datos.gob.mx", "datos_mexico", "https://datos.gob.mx/", False,
         "Datos abiertos del Gobierno Federal", "datos_abiertos_mx", "termino de busqueda"),
    _api("INEGI", "datos_mexico", "https://www.inegi.org.mx/datos/", True,
         "Estadistica oficial: INPC, poblacion, economia (actualizacion de montos, prueba pericial)",
         "inegi_indicador", "clave del indicador"),
    _api("SEPOMEX (IcaliaLabs)", "datos_mexico", "https://github.com/IcaliaLabs/sepomex", False,
         "Verificar colonia, municipio y estado de domicilios para emplazar o notificar",
         "codigo_postal", "codigo postal"),
    _api("Postali", "datos_mexico", "https://postali.app/api", False,
         "Codigos postales de Mexico (alternativa a SEPOMEX)", None, "codigo postal"),
    _api("Apimetro", "datos_mexico", "https://apimetro.dev/swagger/index.html", False,
         "Transporte publico de la CDMX (diligencias en la capital)", None, "consulta"),
    # B. Documentos
    _api("OCR.Space", "documentos", "https://ocr.space/ocrapi", True,
         "OCR de PDF escaneados y fotografias de actuaciones", "ocr",
         "EL DOCUMENTO COMPLETO", "Solo con permitir_envio_externo=true; por defecto ocr es local."),
    _api("iLovePDF", "documentos", "https://developer.ilovepdf.com/", True,
         "Unir, dividir, extraer texto y foliar PDF (250 documentos/mes gratis)", None,
         "EL DOCUMENTO COMPLETO"),
    _api("FynePDF", "documentos", "https://fynepdf.com/developers/docs", True,
         "Comprimir, OCR, testar (redact), unir y dividir PDF", None, "EL DOCUMENTO COMPLETO"),
    _api("KaijuConverter", "documentos", "https://kaijuconverter.com/api-docs", False,
         "Conversion entre 200+ formatos, OCR y PDF/A", None, "EL DOCUMENTO COMPLETO"),
    _api("makesPDF", "documentos", "https://makespdf.com/docs/api", True,
         "Generar PDF/A-2A (archivo a largo plazo) desde Markdown o plantillas", None,
         "EL DOCUMENTO COMPLETO"),
    _api("DocSpring", "documentos", "https://docspring.com/docs/api/", True,
         "Llenar formularios PDF, generar Word y recabar firma electronica", None,
         "EL DOCUMENTO COMPLETO",
         "La firma electronica de un proveedor extranjero no equivale a la FIEL ni a la e.firma del PJF."),
    _api("PandaDoc", "documentos", "https://developers.pandadoc.com", True,
         "Generacion de documentos y firma electronica", None, "EL DOCUMENTO COMPLETO",
         "La firma electronica de un proveedor extranjero no equivale a la FIEL ni a la e.firma del PJF."),
    # C. Dias festivos
    _api("Nager.Date", "calendario", "https://date.nager.at", False,
         "Dias festivos oficiales de Mexico (cotejo; no sustituye a dias_inhabiles)", "festivos", "año"),
    _api("caldays", "calendario", "https://caldays.com/api", False,
         "Dias festivos de 195+ paises", None, "año"),
    _api("Calendarific", "calendario", "https://calendarific.com/", True,
         "Dias festivos mundiales", None, "año"),
    _api("HolidayExplore", "calendario", "https://holidayexplore.com/api-docs/", False,
         "Dias festivos y cierres bancarios", None, "año"),
    # D. Tipo de cambio
    _api("Banxico SIE", "tipo_cambio", "https://www.banxico.org.mx/SieAPIRest/service/v1/", True,
         "Tipo de cambio oficial publicado por Banco de Mexico (art. 8 Ley Monetaria)",
         "banxico_tipo_cambio", "fechas", fuera=True),
    _api("Currency-api", "tipo_cambio", "https://github.com/fawazahmed0/currency-api#readme", False,
         "Tipo de cambio de referencia, sin limite de consultas", "tipo_cambio", "moneda y fecha"),
    _api("Exchangerate.host", "tipo_cambio", "https://exchangerate.host", True,
         "Tipos de cambio y criptomonedas", None, "moneda"),
    _api("AllRatesToday", "tipo_cambio", "https://allratestoday.com/central-bank-rates-api/", False,
         "Tipos de cambio oficiales de 121 bancos centrales", None, "moneda"),
    # E. Audio, transcripcion y traduccion
    _api("Audexum", "audio_traduccion", "https://audexum.com/docs", True,
         "Voz a texto en 25 idiomas (versiones de trabajo de audiencias)", None, "EL AUDIO COMPLETO"),
    _api("Speak AI", "audio_traduccion", "https://docs.speakai.co", True,
         "Transcripcion y analisis de audio y video en 100+ idiomas", None, "EL AUDIO COMPLETO"),
    _api("BRAINIALL", "audio_traduccion", "https://github.com/fasuizu-br/brainiall-transcription-skill",
         True, "Transcripcion en español con separacion por hablante", None, "EL AUDIO COMPLETO"),
    _api("LibreTranslate", "audio_traduccion", "https://libretranslate.com/docs", False,
         "Traduccion de documentos en idioma extranjero (se puede instalar en servidor propio)",
         "traducir", "EL TEXTO COMPLETO",
         "El servicio publico libretranslate.com pide clave; sin clave use LIBRETRANSLATE_URL propio."),
    _api("Langbly", "audio_traduccion", "https://langbly.com/docs", True,
         "Traduccion con deteccion de idioma, 100+ idiomas", None, "EL TEXTO COMPLETO"),
    # F. Verificacion y seguridad
    _api("OpenSanctions", "verificacion", "https://www.opensanctions.org/docs/api/", True,
         "Listas de sanciones y personas politicamente expuestas (debida diligencia, LFPIORPI)",
         "sanciones", "nombre de la persona",
         "El catalogo lo marca sin clave; la API actual pide clave (gratuita para uso no comercial)."),
    _api("VirusTotal", "verificacion", "https://docs.virustotal.com/reference/overview", True,
         "Revisar ligas o archivos sospechosos antes de abrirlos", "virustotal", "URL o hash (no el archivo)"),
    _api("URLScan.io", "verificacion", "https://urlscan.io/about-api/", True,
         "Analisis de URL; aqui solo se buscan escaneos previos, no se envian nuevos",
         "urlscan_buscar", "dominio"),
    _api("RDAP (rdap.org)", "verificacion", "https://rdap.org", False,
         "Titular y fechas de registro de un dominio (indicio en fraude digital)", "whois", "dominio",
         fuera=True),
    _api("IP2WHOIS", "verificacion", "https://www.ip2whois.com/", True,
         "WHOIS de dominios", "ip2whois", "dominio"),
    _api("SecurityTrails", "verificacion", "https://securitytrails.com/corp/apidocs", True,
         "Historico de WHOIS y DNS de un dominio", None, "dominio"),
    # G. Derecho comparado
    _api("BOE (España)", "derecho_comparado", "https://www.boe.es/datosabiertos/", False,
         "Legislacion consolidada española", "boe_legislacion", "termino de busqueda"),
    _api("Global law (Lexifina)", "derecho_comparado", "https://lexifina.com/api/global-law", True,
         "Legislacion de 200+ paises por fecha de vigencia", None, "consulta",
         "Cobertura de Mexico no verificada."),
]

CATEGORIAS = sorted({a["categoria"] for a in CATALOGO})


def catalogo(args):
    cat = (args.get("categoria") or "").strip()
    q = (args.get("busqueda") or "").strip().lower()
    if cat and cat not in CATEGORIAS:
        raise ToolError(f"Categoria desconocida: {cat}. Use una de: {', '.join(CATEGORIAS)}")
    out = [a for a in CATALOGO if (not cat or a["categoria"] == cat)
           and (not q or q in (a["nombre"] + " " + a["uso_juridico"]).lower())]
    activos = {spec["name"] for spec, _ in _tools()}
    return {"total": len(out), "categorias": CATEGORIAS,
            "apis": [dict(a, cliente_activo=bool(a["cliente"] and a["cliente"] in activos)) for a in out]}


# ─── Calendario y plazos (local) ─────────────────────────────────────────────

def _nth_weekday(year, month, weekday, n):
    """n-esimo dia de la semana (0=lunes) del mes."""
    d = dt.date(year, month, 1)
    d += dt.timedelta(days=(weekday - d.weekday()) % 7)
    return d + dt.timedelta(weeks=n - 1)


def _pascua(year):
    """Domingo de Pascua (algoritmo anonimo gregoriano)."""
    a, b, c = year % 19, year // 100, year % 100
    d, e = b // 4, b % 4
    f = (b + 8) // 25
    g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i, k = c // 4, c % 4
    l = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * l) // 451
    month = (h + l - 7 * m + 114) // 31
    day = ((h + l - 7 * m + 114) % 31) + 1
    return dt.date(year, month, day)


FUNDAMENTO = {
    "amparo": "Art. 19 de la Ley de Amparo: son inhabiles sabados, domingos, 1 de enero, 5 de febrero, "
              "21 de marzo, 1 y 5 de mayo, 14 y 16 de septiembre, 12 de octubre, 20 de noviembre y 25 de "
              "diciembre, y los dias en que se suspendan labores en el organo que conoce del juicio.",
    "lft74": "Art. 74 de la Ley Federal del Trabajo (descanso obligatorio): 1 de enero, primer lunes de "
             "febrero, tercer lunes de marzo, 1 de mayo, 16 de septiembre, tercer lunes de noviembre, 1 de "
             "octubre cada seis años (transmision del Ejecutivo Federal), 25 de diciembre y jornada "
             "electoral. Se añaden sabados y domingos.",
}


def _base_inhabiles(year, materia):
    if materia == "amparo":
        fijos = [(1, 1, "1 de enero"), (2, 5, "5 de febrero"), (3, 21, "21 de marzo"),
                 (5, 1, "1 de mayo"), (5, 5, "5 de mayo"), (9, 14, "14 de septiembre"),
                 (9, 16, "16 de septiembre"), (10, 12, "12 de octubre"),
                 (11, 20, "20 de noviembre"), (12, 25, "25 de diciembre")]
        return {dt.date(year, m, d): f"Art. 19 Ley de Amparo ({t})" for m, d, t in fijos}
    if materia == "lft74":
        dias = {
            dt.date(year, 1, 1): "Art. 74-I LFT (1 de enero)",
            _nth_weekday(year, 2, 0, 1): "Art. 74-II LFT (primer lunes de febrero)",
            _nth_weekday(year, 3, 0, 3): "Art. 74-III LFT (tercer lunes de marzo)",
            dt.date(year, 5, 1): "Art. 74-IV LFT (1 de mayo)",
            dt.date(year, 9, 16): "Art. 74-V LFT (16 de septiembre)",
            _nth_weekday(year, 11, 0, 3): "Art. 74-VI LFT (tercer lunes de noviembre)",
            dt.date(year, 12, 25): "Art. 74-VIII LFT (25 de diciembre)",
        }
        if year >= 2024 and (year - 2024) % 6 == 0:
            dias[dt.date(year, 10, 1)] = "Art. 74-VII LFT (transmision del Poder Ejecutivo Federal)"
        return dias
    raise ToolError("materia debe ser 'amparo' o 'lft74'.")


def _parse_fecha(s, campo):
    try:
        return dt.date.fromisoformat(str(s).strip())
    except (ValueError, TypeError):
        raise ToolError(f"{campo}: fecha invalida '{s}', use AAAA-MM-DD.")


def _extras(args):
    """Dias adicionales y periodos de suspension declarados por acuerdo."""
    extra = {}
    for d in args.get("dias_adicionales") or []:
        extra[_parse_fecha(d, "dias_adicionales")] = "Dia adicional declarado inhabil (acuerdo)"
    for p in args.get("periodos_suspension") or []:
        if not isinstance(p, dict):
            raise ToolError("periodos_suspension: cada periodo es {inicio, fin, motivo}.")
        ini, fin = _parse_fecha(p.get("inicio"), "inicio"), _parse_fecha(p.get("fin"), "fin")
        if fin < ini or (fin - ini).days > 366:
            raise ToolError("periodos_suspension: periodo invalido.")
        motivo = str(p.get("motivo") or "Suspension de labores (acuerdo)")
        d = ini
        while d <= fin:
            extra[d] = motivo
            d += dt.timedelta(days=1)
    return extra


def _calendario(year, args):
    materia = args.get("materia") or "amparo"
    dias = _base_inhabiles(year, materia)
    if args.get("incluir_semana_santa"):
        p = _pascua(year)
        dias[p - dt.timedelta(days=3)] = "Jueves santo (solo si lo declara el acuerdo aplicable)"
        dias[p - dt.timedelta(days=2)] = "Viernes santo (solo si lo declara el acuerdo aplicable)"
    for d in args.get("jornadas_electorales") or []:
        f = _parse_fecha(d, "jornadas_electorales")
        dias[f] = "Jornada electoral"
    dias.update({d: m for d, m in _extras(args).items()})
    return materia, dias


def _motivo_inhabil(d, dias):
    if d in dias:
        return dias[d]
    if d.weekday() == 5:
        return "Sabado"
    if d.weekday() == 6:
        return "Domingo"
    return None


ADVERTENCIA_PLAZOS = ("Calculo de apoyo. Verifique los acuerdos del organo de administracion judicial "
                      "(federal) o del Tribunal Superior de Justicia del Estado (fuero comun) que declaren "
                      "dias inhabiles o periodos vacacionales y agreguelos en dias_adicionales o "
                      "periodos_suspension. No compute un plazo fatal solo con esta herramienta.")


def dias_inhabiles(args):
    year = int(args.get("anio") or dt.date.today().year)
    if not 1900 <= year <= 2200:
        raise ToolError("anio fuera de rango.")
    materia, dias = _calendario(year, args)
    lista = [{"fecha": d.isoformat(), "dia": DIAS_SEMANA[d.weekday()], "motivo": m}
             for d, m in sorted(dias.items()) if d.year == year]
    return {"anio": year, "materia": materia, "fundamento": FUNDAMENTO[materia],
            "nota": "Ademas son inhabiles todos los sabados y domingos.",
            "dias": lista, "advertencia": ADVERTENCIA_PLAZOS}


DIAS_SEMANA = ["lunes", "martes", "miercoles", "jueves", "viernes", "sabado", "domingo"]


def computar_plazo(args):
    surte = _parse_fecha(args.get("fecha_surte_efectos"), "fecha_surte_efectos")
    try:
        n = int(args.get("dias"))
    except (TypeError, ValueError):
        raise ToolError("dias debe ser un entero.")
    if not 1 <= n <= MAX_PLAZO:
        raise ToolError(f"dias debe estar entre 1 y {MAX_PLAZO}.")
    cache = {}

    def inhabil(d):
        if d.year not in cache:
            cache[d.year] = _calendario(d.year, args)[1]
        return _motivo_inhabil(d, cache[d.year])

    d, cuenta, saltados, primero = surte, 0, [], None
    while cuenta < n:
        d += dt.timedelta(days=1)
        m = inhabil(d)
        if m:
            if m not in ("Sabado", "Domingo"):
                saltados.append({"fecha": d.isoformat(), "motivo": m})
            continue
        cuenta += 1
        if primero is None:
            primero = d
    materia = args.get("materia") or "amparo"
    return {
        "materia": materia,
        "fecha_surte_efectos": surte.isoformat(),
        "dias_habiles": n,
        "primer_dia_del_computo": primero.isoformat(),
        "ultimo_dia_del_plazo": d.isoformat(),
        "dia_de_la_semana": DIAS_SEMANA[d.weekday()],
        "inhabiles_descontados_entre_semana": saltados,
        "regla_de_computo": ("El computo inicia el dia habil siguiente a aquel en que surte efectos la "
                             "notificacion (art. 18 Ley de Amparo) y solo cuenta dias habiles. La fecha en "
                             "que surte efectos la determina usted (art. 31 Ley de Amparo en amparo; la ley "
                             "procesal aplicable en otras materias)."),
        "fundamento_dias_inhabiles": FUNDAMENTO.get(materia, ""),
        "advertencia": ADVERTENCIA_PLAZOS,
    }


# ─── Archivos: OCR y hash (local primero) ────────────────────────────────────

def _ruta(args):
    ruta = os.path.expanduser(str(args.get("ruta") or ""))
    if not ruta or not os.path.isfile(ruta):
        raise ToolError(f"No existe el archivo: {ruta or '(vacio)'}")
    if os.path.getsize(ruta) > MAX_FILE:
        raise ToolError("Archivo mayor a 50 MB.")
    return ruta


def hash_archivo(args):
    ruta = _ruta(args)
    h = hashlib.sha256()
    with open(ruta, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return {"ruta": ruta, "sha256": h.hexdigest(), "bytes": os.path.getsize(ruta),
            "nota": "Use este hash con la herramienta virustotal; el archivo no sale del equipo."}


def _run(cmd, timeout=300):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ToolError(f"Fallo al ejecutar {cmd[0]}: {e}")
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def _ocr_local(ruta, idioma):
    es_pdf = ruta.lower().endswith(".pdf")
    if es_pdf and shutil.which("pdftotext"):
        code, out, _ = _run(["pdftotext", "-layout", ruta, "-"])
        if code == 0 and len(out.strip()) >= 50:
            return out, "pdftotext (capa de texto del PDF)"
    if not shutil.which("tesseract"):
        return None, ("No hay capa de texto y tesseract no esta instalado. Instale tesseract-ocr y "
                      "tesseract-ocr-spa (y poppler-utils para PDF), o autorice OCR.Space.")
    if es_pdf:
        if not shutil.which("pdftoppm"):
            return None, "Para PDF escaneados se requiere pdftoppm (poppler-utils)."
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = _run(["pdftoppm", "-r", "300", "-png", ruta, os.path.join(tmp, "p")])
            if code != 0:
                raise ToolError(f"pdftoppm fallo: {err.strip()[:300]}")
            textos = []
            for img in sorted(os.listdir(tmp)):
                code, out, err = _run(["tesseract", os.path.join(tmp, img), "-", "-l", idioma])
                if code != 0:
                    raise ToolError(f"tesseract fallo: {err.strip()[:300]}")
                textos.append(out)
            return "\f".join(textos), "tesseract local (PDF escaneado)"
    code, out, err = _run(["tesseract", ruta, "-", "-l", idioma])
    if code != 0:
        raise ToolError(f"tesseract fallo: {err.strip()[:300]}")
    return out, "tesseract local"


def _multipart(fields, file_field, filename, data):
    boundary = uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    safe = os.path.basename(filename).replace('"', "")
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{file_field}"; '
                 f'filename="{safe}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode())
    parts.append(data + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _ocr_space(ruta, idioma):
    key = os.environ.get("OCRSPACE_API_KEY", "").strip()
    if not key:
        raise ToolError("Falta OCRSPACE_API_KEY para usar OCR.Space.")
    with open(ruta, "rb") as fh:
        data = fh.read()
    body, ctype = _multipart({"language": idioma, "isOverlayRequired": "false", "OCREngine": "2"},
                             "file", ruta, data)
    res = _http("https://api.ocr.space/parse/image", data=body,
                headers={"apikey": key, "Content-Type": ctype}, method="POST")
    if res.get("IsErroredOnProcessing"):
        raise ToolError("OCR.Space: " + "; ".join(map(str, res.get("ErrorMessage") or ["error"])))
    return "\f".join(p.get("ParsedText", "") for p in res.get("ParsedResults") or []), "OCR.Space (externo)"


def ocr(args):
    ruta = _ruta(args)
    idioma = str(args.get("idioma") or "spa")
    if not idioma.isalpha() and "+" not in idioma:
        raise ToolError("idioma invalido (ej. spa, eng, spa+eng).")
    externo = bool(args.get("permitir_envio_externo"))
    texto, metodo = _ocr_local(ruta, idioma)
    if texto is None:
        if not externo:
            raise ToolError(metodo + " No se envio nada a terceros (permitir_envio_externo=false).")
        texto, metodo = _ocr_space(ruta, "spa" if idioma.startswith("spa") else idioma[:3])
    recortado = len(texto) > MAX_TEXT
    return {"ruta": ruta, "metodo": metodo, "caracteres": len(texto), "recortado": recortado,
            "texto": texto[:MAX_TEXT]}


# ─── HTTP ────────────────────────────────────────────────────────────────────

def _http(url, data=None, headers=None, method="GET", as_json=True):
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    host = urllib.parse.urlsplit(url).hostname
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise ToolError(f"{host}: sin resultados (HTTP 404).")
        if e.code in (401, 403):
            raise ToolError(f"{host}: acceso denegado (HTTP {e.code}); revise la clave o la red.")
        raise ToolError(f"{host} respondio HTTP {e.code}.")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ToolError(f"No se pudo consultar {host}: {e}")
    if not as_json:
        return raw
    try:
        return json.loads(raw)
    except ValueError:
        raise ToolError(f"{host} no devolvio JSON valido.")


def _env(nombre):
    return os.environ.get(nombre, "").strip()


def _q(s):
    return urllib.parse.quote(str(s), safe="")


# ─── APIs en linea sin clave ─────────────────────────────────────────────────

def festivos(args):
    year = int(args.get("anio") or dt.date.today().year)
    pais = str(args.get("pais") or "MX").upper()
    if not (pais.isalpha() and len(pais) == 2):
        raise ToolError("pais debe ser un codigo ISO de 2 letras.")
    res = _http(f"https://date.nager.at/api/v3/PublicHolidays/{year}/{pais}")
    return {"fuente": "Nager.Date", "anio": year, "pais": pais,
            "festivos": [{"fecha": x.get("date"), "nombre": x.get("localName") or x.get("name")}
                         for x in res if isinstance(x, dict)],
            "advertencia": "Feriados civiles, no dias inhabiles procesales. Para plazos use dias_inhabiles."}


SEPOMEX_URL = "https://sepomex.icalialabs.com/api/v1/zip_codes"


def codigo_postal(args):
    cp = str(args.get("cp") or "").strip()
    if not (cp.isdigit() and len(cp) == 5):
        raise ToolError("cp debe tener 5 digitos.")
    base = _env("SEPOMEX_URL") or SEPOMEX_URL
    res = _http(f"{base}?zip_code={cp}")
    filas = res.get("zip_codes") if isinstance(res, dict) else res
    filas = filas or []
    return {"fuente": "SEPOMEX", "cp": cp, "resultados": len(filas),
            "asentamientos": [{"colonia": f.get("d_asenta"), "tipo": f.get("d_tipo_asenta"),
                               "municipio": f.get("d_mnpio"), "estado": f.get("d_estado"),
                               "ciudad": f.get("d_ciudad")} for f in filas if isinstance(f, dict)]}


def tipo_cambio(args):
    base = str(args.get("moneda") or "usd").lower()
    destino = str(args.get("destino") or "mxn").lower()
    if not (base.isalpha() and destino.isalpha()):
        raise ToolError("moneda y destino son codigos ISO (usd, eur, mxn).")
    fecha = args.get("fecha")
    tag = _parse_fecha(fecha, "fecha").isoformat() if fecha else "latest"
    res = _http(f"https://cdn.jsdelivr.net/npm/@fawazahmed0/currency-api@{tag}/v1/currencies/{base}.json")
    tasa = (res.get(base) or {}).get(destino)
    if tasa is None:
        raise ToolError(f"Sin tipo de cambio {base}->{destino} para {tag}.")
    return {"fuente": "Currency-api (referencia, no oficial)", "fecha": res.get("date"),
            "de": base.upper(), "a": destino.upper(), "tasa": tasa,
            "advertencia": ("Para solventar obligaciones en moneda extranjera en Mexico rige el tipo de cambio "
                            "que publica Banco de Mexico en el DOF (art. 8 Ley Monetaria). Use "
                            "banxico_tipo_cambio si necesita el dato oficial.")}


def _dominio(args):
    d = str(args.get("dominio") or "").strip().lower().rstrip(".")
    if "://" in d:
        d = urllib.parse.urlsplit(d).hostname or ""
    if not d or "/" in d or " " in d or "." not in d:
        raise ToolError("dominio invalido (ej. ejemplo.com).")
    return d


def whois(args):
    d = _dominio(args)
    res = _http(f"https://rdap.org/domain/{_q(d)}",
                headers={"Accept": "application/rdap+json, application/json"})
    eventos = {e.get("eventAction"): e.get("eventDate") for e in res.get("events") or []}
    entidades = []
    for ent in res.get("entities") or []:
        nombre = None
        for campo in (ent.get("vcardArray") or [None, []])[1]:
            if isinstance(campo, list) and campo and campo[0] == "fn":
                nombre = campo[-1]
        entidades.append({"roles": ent.get("roles"), "nombre": nombre})
    return {"fuente": "RDAP", "dominio": res.get("ldhName") or d, "estado": res.get("status"),
            "registro": eventos.get("registration"), "ultima_modificacion": eventos.get("last changed"),
            "expiracion": eventos.get("expiration"), "entidades": entidades,
            "servidores_dns": [n.get("ldhName") for n in res.get("nameservers") or []]}


DATOSGOB_URL = "https://datos.gob.mx/busca/api/3/action/package_search"


def datos_abiertos_mx(args):
    q = str(args.get("busqueda") or "").strip()
    if not q:
        raise ToolError("busqueda es obligatoria.")
    rows = max(1, min(int(args.get("limite") or 10), 50))
    base = _env("DATOSGOBMX_URL") or DATOSGOB_URL
    res = _http(f"{base}?q={_q(q)}&rows={rows}")
    r = res.get("result") or {}
    return {"fuente": "datos.gob.mx (CKAN)", "total": r.get("count"),
            "conjuntos": [{"titulo": p.get("title"), "nombre": p.get("name"),
                           "organizacion": (p.get("organization") or {}).get("title"),
                           "recursos": [{"formato": x.get("format"), "url": x.get("url")}
                                        for x in (p.get("resources") or [])[:5]]}
                          for p in r.get("results") or []]}


def boe_legislacion(args):
    q = str(args.get("busqueda") or "").strip()
    if not q:
        raise ToolError("busqueda es obligatoria.")
    limite = max(1, min(int(args.get("limite") or 10), 50))
    consulta = json.dumps({"query": {"query_string": {"query": f"titulo:({q})"}}}, ensure_ascii=False)
    res = _http("https://www.boe.es/datosabiertos/api/legislacion-consolidada"
                f"?query={_q(consulta)}&limit={limite}")
    datos = res.get("data") or []
    return {"fuente": "BOE, legislacion consolidada (España)",
            "resultados": [{"identificador": x.get("identificador"), "titulo": x.get("titulo"),
                            "rango": (x.get("rango") or {}).get("texto") if isinstance(x.get("rango"), dict)
                            else x.get("rango"),
                            "fecha_publicacion": x.get("fecha_publicacion"),
                            "vigente": x.get("vigencia_agotada") in ("N", False),
                            "url": x.get("url_html_consolidada")} for x in datos if isinstance(x, dict)],
            "nota": "Derecho extranjero: util solo como referencia comparada."}


# ─── APIs en linea con clave ─────────────────────────────────────────────────

BANXICO_SERIES = {
    "obligaciones": ("SF60653", "Tipo de cambio para solventar obligaciones denominadas en moneda "
                                "extranjera (publicado en el DOF)"),
    "fix": ("SF43718", "Tipo de cambio FIX"),
}


def banxico_tipo_cambio(args):
    clave = str(args.get("serie") or "obligaciones")
    serie, desc = BANXICO_SERIES.get(clave, (clave, "Serie indicada por el usuario"))
    if not serie.isalnum():
        raise ToolError("serie invalida.")
    ini = _parse_fecha(args.get("fecha_inicio"), "fecha_inicio")
    fin = _parse_fecha(args.get("fecha_fin") or args.get("fecha_inicio"), "fecha_fin")
    if fin < ini:
        raise ToolError("fecha_fin anterior a fecha_inicio.")
    res = _http(f"https://www.banxico.org.mx/SieAPIRest/service/v1/series/{serie}/datos/"
                f"{ini.isoformat()}/{fin.isoformat()}", headers={"Bmx-Token": _env("BANXICO_TOKEN")})
    series = (res.get("bmx") or {}).get("series") or []
    datos = series[0].get("datos") if series else []
    return {"fuente": "Banco de Mexico, SIE", "serie": serie, "descripcion": desc,
            "datos": [{"fecha": x.get("fecha"), "valor": x.get("dato")} for x in datos or []],
            "fundamento": "Art. 8 de la Ley Monetaria de los Estados Unidos Mexicanos.",
            "nota": "Las fechas del SIE vienen en formato dd/mm/aaaa. Para prueba en juicio, cite el DOF."}


def inegi_indicador(args):
    ind = str(args.get("indicador") or "").strip()
    if not ind.isdigit():
        raise ToolError("indicador debe ser la clave numerica de INEGI (ej. INPC general).")
    area = str(args.get("area") or "00")
    fuente = "BIE" if str(args.get("fuente") or "BIE").upper() == "BIE" else "BISE"
    if not area.isdigit():
        raise ToolError("area invalida.")
    res = _http("https://www.inegi.org.mx/app/api/indicadores/desarrolladores/jsonxml/INDICATOR/"
                f"{ind}/es/{area}/{'true' if args.get('solo_ultimo') else 'false'}/{fuente}/2.0/"
                f"{_q(_env('INEGI_TOKEN'))}?type=json")
    series = res.get("Series") or []
    obs = series[0].get("OBSERVATIONS") if series else []
    return {"fuente": f"INEGI ({fuente})", "indicador": ind,
            "observaciones": [{"periodo": o.get("TIME_PERIOD"), "valor": o.get("OBS_VALUE")}
                              for o in (obs or [])[:240]]}


def sanciones(args):
    nombre = str(args.get("nombre") or "").strip()
    if len(nombre) < 3:
        raise ToolError("nombre demasiado corto.")
    limite = max(1, min(int(args.get("limite") or 10), 50))
    res = _http(f"https://api.opensanctions.org/search/default?q={_q(nombre)}&limit={limite}",
                headers={"Authorization": f"ApiKey {_env('OPENSANCTIONS_API_KEY')}"})
    return {"fuente": "OpenSanctions", "consulta": nombre,
            "total": (res.get("total") or {}).get("value") if isinstance(res.get("total"), dict)
            else res.get("total"),
            "coincidencias": [{"id": r.get("id"), "nombre": r.get("caption"), "tipo": r.get("schema"),
                               "temas": (r.get("properties") or {}).get("topics"),
                               "paises": (r.get("properties") or {}).get("country"),
                               "listas": r.get("datasets")} for r in res.get("results") or []],
            "advertencia": "Una coincidencia de nombre no acredita identidad; confirme con otros datos."}


def virustotal(args):
    url, sha = args.get("url"), args.get("sha256")
    h = {"x-apikey": _env("VIRUSTOTAL_API_KEY")}
    if sha:
        sha = str(sha).strip().lower()
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise ToolError("sha256 invalido; obtengalo con hash_archivo.")
        res = _http(f"https://www.virustotal.com/api/v3/files/{sha}", headers=h)
        objetivo = sha
    elif url:
        uid = base64.urlsafe_b64encode(str(url).strip().encode()).decode().rstrip("=")
        res = _http(f"https://www.virustotal.com/api/v3/urls/{uid}", headers=h)
        objetivo = url
    else:
        raise ToolError("Indique url o sha256.")
    attr = (res.get("data") or {}).get("attributes") or {}
    return {"fuente": "VirusTotal", "objetivo": objetivo,
            "estadisticas": attr.get("last_analysis_stats"), "reputacion": attr.get("reputation"),
            "ultimo_analisis": attr.get("last_analysis_date"),
            "nota": "Solo se consulto un analisis existente; nada se subio."}


def urlscan_buscar(args):
    d = _dominio(args)
    res = _http(f"https://urlscan.io/api/v1/search/?q={_q('domain:' + d)}&size=20",
                headers={"API-Key": _env("URLSCAN_API_KEY")})
    return {"fuente": "URLScan.io", "dominio": d, "total": res.get("total"),
            "escaneos": [{"fecha": (r.get("task") or {}).get("time"), "url": (r.get("page") or {}).get("url"),
                          "ip": (r.get("page") or {}).get("ip"), "pais": (r.get("page") or {}).get("country"),
                          "reporte": r.get("result")} for r in res.get("results") or []],
            "nota": "No se envio un escaneo nuevo (los escaneos de URLScan pueden ser publicos)."}


def ip2whois(args):
    d = _dominio(args)
    res = _http(f"https://api.ip2whois.com/v2?key={_q(_env('IP2WHOIS_API_KEY'))}&domain={_q(d)}")
    return {"fuente": "IP2WHOIS", "dominio": res.get("domain") or d,
            "creado": res.get("create_date"), "actualizado": res.get("update_date"),
            "expira": res.get("expire_date"), "antiguedad_dias": res.get("domain_age"),
            "registrador": (res.get("registrar") or {}).get("name"),
            "titular": res.get("registrant"), "servidores_dns": res.get("nameservers")}


def traducir(args):
    texto = str(args.get("texto") or "")
    if not texto.strip():
        raise ToolError("texto vacio.")
    if not args.get("permitir_envio_externo"):
        raise ToolError("El texto completo se enviaria a un tercero. Repita con "
                        "permitir_envio_externo=true si el texto no contiene datos confidenciales.")
    base = (_env("LIBRETRANSLATE_URL") or "https://libretranslate.com").rstrip("/")
    payload = {"q": texto[:20000], "source": args.get("origen") or "auto",
               "target": args.get("destino") or "es", "format": "text"}
    if _env("LIBRETRANSLATE_API_KEY"):
        payload["api_key"] = _env("LIBRETRANSLATE_API_KEY")
    res = _http(f"{base}/translate", data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
    return {"fuente": f"LibreTranslate ({urllib.parse.urlsplit(base).hostname})",
            "traduccion": res.get("translatedText"), "idioma_detectado": res.get("detectedLanguage"),
            "nota": "Traduccion automatica sin valor de traduccion pericial."}


# ─── Definicion de herramientas ──────────────────────────────────────────────

_RO = {"readOnlyHint": True, "openWorldHint": True}
_LOCAL = {"readOnlyHint": True, "openWorldHint": False}
_FECHA = {"type": "string", "description": "Fecha AAAA-MM-DD."}
_CAL_PROPS = {
    "materia": {"type": "string", "enum": ["amparo", "lft74"], "default": "amparo",
                "description": "amparo: art. 19 Ley de Amparo. lft74: art. 74 LFT como base para otras "
                               "materias (fuero comun: agregue los acuerdos del TSJ)."},
    "dias_adicionales": {"type": "array", "items": _FECHA,
                         "description": "Dias declarados inhabiles por acuerdo."},
    "periodos_suspension": {"type": "array", "items": {"type": "object", "properties": {
        "inicio": _FECHA, "fin": _FECHA, "motivo": {"type": "string"}}, "required": ["inicio", "fin"]},
        "description": "Periodos vacacionales o de suspension de labores."},
    "incluir_semana_santa": {"type": "boolean", "default": False,
                             "description": "Jueves y viernes santo, solo si el acuerdo aplicable los declara."},
    "jornadas_electorales": {"type": "array", "items": _FECHA},
}
_EXTERNO = {"type": "boolean", "default": False,
            "description": "Autoriza enviar el contenido completo a un servicio de terceros."}
_DOMINIO = {"type": "object", "properties": {"dominio": {"type": "string"}}, "required": ["dominio"]}

TOOLS = [
    ({"name": "catalogo",
      "description": "Lista las APIs de public-apis utiles para un despacho juridico mexicano, con categoria, "
                     "si requieren clave, uso juridico, que dato sale del equipo y que herramienta las usa.",
      "inputSchema": {"type": "object", "properties": {
          "categoria": {"type": "string", "enum": CATEGORIAS},
          "busqueda": {"type": "string"}}},
      "annotations": _LOCAL}, catalogo, None),
    ({"name": "dias_inhabiles",
      "description": "Dias inhabiles de un año segun el art. 19 de la Ley de Amparo o el art. 74 LFT, mas "
                     "los dias y periodos que indique el usuario por acuerdo. Calculo local.",
      "inputSchema": {"type": "object", "properties": dict(
          {"anio": {"type": "integer"}}, **_CAL_PROPS)},
      "annotations": _LOCAL}, dias_inhabiles, None),
    ({"name": "computar_plazo",
      "description": "Calcula el ultimo dia de un plazo en dias habiles a partir de la fecha en que surte "
                     "efectos la notificacion (art. 18 Ley de Amparo). Calculo local de apoyo; el usuario "
                     "debe agregar los acuerdos de suspension de labores.",
      "inputSchema": {"type": "object", "properties": dict({
          "fecha_surte_efectos": _FECHA,
          "dias": {"type": "integer", "minimum": 1, "description": "Ej. 15 para demanda de amparo (art. 17)."}},
          **_CAL_PROPS), "required": ["fecha_surte_efectos", "dias"]},
      "annotations": _LOCAL}, computar_plazo, None),
    ({"name": "ocr",
      "description": "Extrae el texto de un PDF o imagen local. Usa pdftotext y tesseract en el equipo; solo "
                     "envia el documento a OCR.Space si permitir_envio_externo=true y hay OCRSPACE_API_KEY.",
      "inputSchema": {"type": "object", "properties": {
          "ruta": {"type": "string"}, "idioma": {"type": "string", "default": "spa"},
          "permitir_envio_externo": _EXTERNO}, "required": ["ruta"]},
      "annotations": _LOCAL}, ocr, None),
    ({"name": "hash_archivo",
      "description": "SHA-256 de un archivo local para revisarlo en VirusTotal sin subirlo.",
      "inputSchema": {"type": "object", "properties": {"ruta": {"type": "string"}}, "required": ["ruta"]},
      "annotations": _LOCAL}, hash_archivo, None),
    ({"name": "festivos",
      "description": "Dias festivos oficiales de un pais (Nager.Date). Solo para cotejo: no son los dias "
                     "inhabiles procesales.",
      "inputSchema": {"type": "object", "properties": {
          "anio": {"type": "integer"}, "pais": {"type": "string", "default": "MX"}}},
      "annotations": _RO}, festivos, None),
    ({"name": "codigo_postal",
      "description": "Colonias, municipio y estado de un codigo postal mexicano (SEPOMEX).",
      "inputSchema": {"type": "object", "properties": {"cp": {"type": "string"}}, "required": ["cp"]},
      "annotations": _RO}, codigo_postal, None),
    ({"name": "tipo_cambio",
      "description": "Tipo de cambio de referencia (Currency-api). No es el tipo de cambio oficial.",
      "inputSchema": {"type": "object", "properties": {
          "moneda": {"type": "string", "default": "usd"}, "destino": {"type": "string", "default": "mxn"},
          "fecha": _FECHA}},
      "annotations": _RO}, tipo_cambio, None),
    ({"name": "whois",
      "description": "Datos de registro de un dominio por RDAP: fechas, registrador, entidades y DNS.",
      "inputSchema": _DOMINIO, "annotations": _RO}, whois, None),
    ({"name": "datos_abiertos_mx",
      "description": "Busca conjuntos de datos en datos.gob.mx.",
      "inputSchema": {"type": "object", "properties": {
          "busqueda": {"type": "string"}, "limite": {"type": "integer", "default": 10}},
          "required": ["busqueda"]},
      "annotations": _RO}, datos_abiertos_mx, None),
    ({"name": "boe_legislacion",
      "description": "Busca normas en la legislacion consolidada del BOE (España), para derecho comparado.",
      "inputSchema": {"type": "object", "properties": {
          "busqueda": {"type": "string"}, "limite": {"type": "integer", "default": 10}},
          "required": ["busqueda"]},
      "annotations": _RO}, boe_legislacion, None),
    ({"name": "banxico_tipo_cambio",
      "description": "Tipo de cambio oficial de Banco de Mexico (SIE). serie 'obligaciones' (DOF, art. 8 "
                     "Ley Monetaria), 'fix' o una clave de serie del SIE.",
      "inputSchema": {"type": "object", "properties": {
          "fecha_inicio": _FECHA, "fecha_fin": _FECHA,
          "serie": {"type": "string", "default": "obligaciones"}}, "required": ["fecha_inicio"]},
      "annotations": _RO}, banxico_tipo_cambio, "BANXICO_TOKEN"),
    ({"name": "inegi_indicador",
      "description": "Serie de un indicador de INEGI (BIE o BISE), por ejemplo el INPC.",
      "inputSchema": {"type": "object", "properties": {
          "indicador": {"type": "string"}, "area": {"type": "string", "default": "00"},
          "fuente": {"type": "string", "enum": ["BIE", "BISE"], "default": "BIE"},
          "solo_ultimo": {"type": "boolean", "default": False}}, "required": ["indicador"]},
      "annotations": _RO}, inegi_indicador, "INEGI_TOKEN"),
    ({"name": "sanciones",
      "description": "Busca una persona o empresa en listas de sanciones y PEP (OpenSanctions).",
      "inputSchema": {"type": "object", "properties": {
          "nombre": {"type": "string"}, "limite": {"type": "integer", "default": 10}}, "required": ["nombre"]},
      "annotations": _RO}, sanciones, "OPENSANCTIONS_API_KEY"),
    ({"name": "virustotal",
      "description": "Reputacion de una URL o de un archivo por su SHA-256 en VirusTotal. No sube archivos.",
      "inputSchema": {"type": "object", "properties": {
          "url": {"type": "string"}, "sha256": {"type": "string"}}},
      "annotations": _RO}, virustotal, "VIRUSTOTAL_API_KEY"),
    ({"name": "urlscan_buscar",
      "description": "Escaneos publicos previos de un dominio en URLScan.io. No envia escaneos nuevos.",
      "inputSchema": _DOMINIO, "annotations": _RO}, urlscan_buscar, "URLSCAN_API_KEY"),
    ({"name": "ip2whois",
      "description": "WHOIS de un dominio por IP2WHOIS (titular, registrador, antiguedad).",
      "inputSchema": _DOMINIO, "annotations": _RO}, ip2whois, "IP2WHOIS_API_KEY"),
    ({"name": "traducir",
      "description": "Traduce texto con LibreTranslate. Envia el texto a un tercero: requiere "
                     "permitir_envio_externo=true.",
      "inputSchema": {"type": "object", "properties": {
          "texto": {"type": "string"}, "origen": {"type": "string", "default": "auto"},
          "destino": {"type": "string", "default": "es"}, "permitir_envio_externo": _EXTERNO},
          "required": ["texto"]},
      "annotations": _RO}, traducir, ("LIBRETRANSLATE_API_KEY", "LIBRETRANSLATE_URL")),
]


def _activa(req):
    if req is None:
        return True
    if isinstance(req, tuple):
        return any(_env(r) for r in req)
    return bool(_env(req))


def _tools():
    return [(spec, fn) for spec, fn, req in TOOLS if _activa(req)]


# ─── JSON-RPC sobre stdio ────────────────────────────────────────────────────

def _send(message):
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _handle_request(msg):
    method, params = msg.get("method"), msg.get("params") or {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [spec for spec, _ in _tools()]}
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        fn = next((f for spec, f in _tools() if spec["name"] == name), None)
        if fn is None:
            raise InvalidParams(f"Herramienta desconocida o sin clave configurada: {name}")
        try:
            result = fn(args)
            return {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=1)}],
                    "isError": False}
        except (ToolError, ValueError) as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
    raise LookupError(f"Method not found: {method}")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stdin.reconfigure(encoding="utf-8")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        if not isinstance(msg, dict) or "id" not in msg:
            continue
        try:
            _send({"jsonrpc": "2.0", "id": msg["id"], "result": _handle_request(msg)})
        except InvalidParams as e:
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32602, "message": str(e)}})
        except LookupError as e:
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": str(e)}})
        except Exception as e:  # una llamada fallida no debe tumbar el servidor
            _send({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": str(e)}})


if __name__ == "__main__":
    main()
