"""Pruebas del MCP de APIs juridicas (mcp/apisjuridicas/server.py).

Sin red: urllib.request.urlopen se sustituye. Cubre el computo de dias inhabiles y plazos,
el control de envio externo, las herramientas condicionadas a clave y el protocolo JSON-RPC.
"""
import importlib.util
import io
import json
import os
import tempfile
import unittest
from unittest.mock import patch

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SERVER = os.path.join(_REPO, "mcp", "apisjuridicas", "server.py")
_spec = importlib.util.spec_from_file_location("cbh_apisjuridicas", _SERVER)
aj = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(aj)

CLAVES = ["BANXICO_TOKEN", "INEGI_TOKEN", "OPENSANCTIONS_API_KEY", "VIRUSTOTAL_API_KEY",
          "URLSCAN_API_KEY", "IP2WHOIS_API_KEY", "LIBRETRANSLATE_API_KEY", "LIBRETRANSLATE_URL",
          "OCRSPACE_API_KEY"]
SIN_CLAVES = {k: v for k, v in os.environ.items() if k not in CLAVES}


class _Resp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Capturador:
    """urlopen falso que guarda las peticiones."""
    def __init__(self, payload):
        self.payload, self.reqs = payload, []

    def __call__(self, req, timeout=None):
        self.reqs.append(req)
        return _Resp(self.payload)


def _call(name, args):
    return aj._handle_request({"method": "tools/call", "params": {"name": name, "arguments": args}})


class DiasInhabiles(unittest.TestCase):
    def test_amparo_art19(self):
        r = aj.dias_inhabiles({"anio": 2027, "materia": "amparo"})
        fechas = {d["fecha"] for d in r["dias"]}
        for f in ["2027-01-01", "2027-02-05", "2027-03-21", "2027-05-01", "2027-05-05",
                  "2027-09-14", "2027-09-16", "2027-10-12", "2027-11-20", "2027-12-25"]:
            self.assertIn(f, fechas)
        self.assertEqual(len(fechas), 10)

    def test_lft74_lunes_moviles_y_transmision(self):
        f = {d["fecha"] for d in aj.dias_inhabiles({"anio": 2030, "materia": "lft74"})["dias"]}
        self.assertIn("2030-02-04", f)   # primer lunes de febrero
        self.assertIn("2030-03-18", f)   # tercer lunes de marzo
        self.assertIn("2030-11-18", f)   # tercer lunes de noviembre
        self.assertIn("2030-10-01", f)   # transmision del Ejecutivo
        f27 = {d["fecha"] for d in aj.dias_inhabiles({"anio": 2027, "materia": "lft74"})["dias"]}
        self.assertNotIn("2027-10-01", f27)

    def test_semana_santa(self):
        f = {d["fecha"] for d in aj.dias_inhabiles({"anio": 2027, "incluir_semana_santa": True})["dias"]}
        self.assertIn("2027-03-25", f)  # Pascua 2027: 28 de marzo
        self.assertIn("2027-03-26", f)

    def test_materia_invalida(self):
        with self.assertRaises(aj.ToolError):
            aj.dias_inhabiles({"anio": 2027, "materia": "penal"})


class Plazos(unittest.TestCase):
    def test_quince_dias_salta_fines_de_semana(self):
        # surte efectos lunes 2027-01-04; dia 1 = martes 5 ... 15 habiles = lunes 2027-01-25
        r = aj.computar_plazo({"fecha_surte_efectos": "2027-01-04", "dias": 15})
        self.assertEqual(r["primer_dia_del_computo"], "2027-01-05")
        self.assertEqual(r["ultimo_dia_del_plazo"], "2027-01-25")

    def test_salta_inhabil_art19(self):
        # 2027-02-05 es viernes inhabil (art. 19); surte efectos jueves 4
        r = aj.computar_plazo({"fecha_surte_efectos": "2027-02-04", "dias": 1})
        self.assertEqual(r["ultimo_dia_del_plazo"], "2027-02-08")
        self.assertEqual(r["inhabiles_descontados_entre_semana"][0]["fecha"], "2027-02-05")

    def test_periodo_vacacional_y_cambio_de_anio(self):
        r = aj.computar_plazo({"fecha_surte_efectos": "2027-12-14", "dias": 3,
                               "periodos_suspension": [{"inicio": "2027-12-16", "fin": "2028-01-01"}]})
        # 15 (mie) = 1; 16-dic a 1-ene suspendido; 3-ene-2028 (lun) = 2; 4 = 3
        self.assertEqual(r["ultimo_dia_del_plazo"], "2028-01-04")

    def test_dias_adicionales(self):
        r = aj.computar_plazo({"fecha_surte_efectos": "2027-01-04", "dias": 1,
                               "dias_adicionales": ["2027-01-05"]})
        self.assertEqual(r["ultimo_dia_del_plazo"], "2027-01-06")

    def test_validacion(self):
        for args in [{"fecha_surte_efectos": "04/01/2027", "dias": 3},
                     {"fecha_surte_efectos": "2027-01-04", "dias": 0},
                     {"fecha_surte_efectos": "2027-01-04", "dias": "x"}]:
            with self.assertRaises(aj.ToolError):
                aj.computar_plazo(args)


class Archivos(unittest.TestCase):
    def test_hash(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b"abc")
        try:
            r = aj.hash_archivo({"ruta": fh.name})
            self.assertEqual(r["sha256"],
                             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        finally:
            os.unlink(fh.name)

    def test_ocr_no_envia_sin_permiso(self):
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            fh.write(b"\x89PNG")
        try:
            fake = Capturador({})
            with patch.object(aj, "_ocr_local", return_value=(None, "sin OCR local.")), \
                 patch.object(aj.urllib.request, "urlopen", fake), \
                 patch.dict(os.environ, {"OCRSPACE_API_KEY": "k"}):
                with self.assertRaises(aj.ToolError):
                    aj.ocr({"ruta": fh.name})
            self.assertEqual(fake.reqs, [])
        finally:
            os.unlink(fh.name)

    def test_ocr_space_con_permiso(self):
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            fh.write(b"\x89PNG")
        try:
            fake = Capturador({"ParsedResults": [{"ParsedText": "SENTENCIA"}]})
            with patch.object(aj, "_ocr_local", return_value=(None, "sin OCR local.")), \
                 patch.object(aj.urllib.request, "urlopen", fake), \
                 patch.dict(os.environ, {"OCRSPACE_API_KEY": "k"}):
                r = aj.ocr({"ruta": fh.name, "permitir_envio_externo": True})
            self.assertEqual(r["texto"], "SENTENCIA")
            self.assertEqual(fake.reqs[0].get_header("Apikey"), "k")
        finally:
            os.unlink(fh.name)

    def test_ocr_archivo_inexistente(self):
        with self.assertRaises(aj.ToolError):
            aj.ocr({"ruta": "/no/existe.pdf"})


class Linea(unittest.TestCase):
    def test_codigo_postal(self):
        fake = Capturador({"zip_codes": [{"d_asenta": "Granjas", "d_mnpio": "Chihuahua",
                                          "d_estado": "Chihuahua", "d_tipo_asenta": "Colonia"}]})
        with patch.object(aj.urllib.request, "urlopen", fake):
            r = aj.codigo_postal({"cp": "31100"})
        self.assertEqual(r["asentamientos"][0]["colonia"], "Granjas")
        self.assertIn("zip_code=31100", fake.reqs[0].full_url)
        with self.assertRaises(aj.ToolError):
            aj.codigo_postal({"cp": "311"})

    def test_tipo_cambio(self):
        fake = Capturador({"date": "2026-12-01", "usd": {"mxn": 18.5}})
        with patch.object(aj.urllib.request, "urlopen", fake):
            r = aj.tipo_cambio({"fecha": "2026-12-01"})
        self.assertEqual(r["tasa"], 18.5)
        self.assertIn("currency-api@2026-12-01", fake.reqs[0].full_url)

    def test_whois_normaliza_url(self):
        fake = Capturador({"ldhName": "EJEMPLO.MX", "events": [
            {"eventAction": "registration", "eventDate": "2020-01-01"}]})
        with patch.object(aj.urllib.request, "urlopen", fake):
            r = aj.whois({"dominio": "https://ejemplo.mx/ruta"})
        self.assertEqual(r["registro"], "2020-01-01")
        self.assertTrue(fake.reqs[0].full_url.endswith("/domain/ejemplo.mx"))

    def test_http_error(self):
        def raise404(req, timeout=None):
            err = aj.urllib.error.HTTPError(req.full_url, 404, "", {}, io.BytesIO(b""))
            err.close()
            raise err
        with patch.object(aj.urllib.request, "urlopen", raise404):
            with self.assertRaises(aj.ToolError):
                aj.festivos({"anio": 2027})

    def test_traducir_requiere_permiso(self):
        with patch.dict(os.environ, {"LIBRETRANSLATE_URL": "https://lt.local"}):
            with self.assertRaises(aj.ToolError):
                aj.traducir({"texto": "hello"})

    def test_virustotal_por_url(self):
        fake = Capturador({"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}})
        with patch.object(aj.urllib.request, "urlopen", fake), \
             patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "k"}):
            r = aj.virustotal({"url": "http://x.test/"})
        self.assertEqual(r["estadisticas"]["malicious"], 2)
        self.assertNotIn("=", fake.reqs[0].full_url.rsplit("/", 1)[1])


class Protocolo(unittest.TestCase):
    def test_herramientas_con_clave_ocultas(self):
        with patch.dict(os.environ, SIN_CLAVES, clear=True):
            nombres = {t["name"] for t in aj._handle_request({"method": "tools/list"})["tools"]}
        self.assertIn("computar_plazo", nombres)
        self.assertNotIn("sanciones", nombres)
        with patch.dict(os.environ, dict(SIN_CLAVES, OPENSANCTIONS_API_KEY="k"), clear=True):
            nombres = {t["name"] for t in aj._handle_request({"method": "tools/list"})["tools"]}
        self.assertIn("sanciones", nombres)

    def test_tools_call_y_error(self):
        r = _call("computar_plazo", {"fecha_surte_efectos": "2027-01-04", "dias": 15})
        self.assertFalse(r["isError"])
        self.assertEqual(json.loads(r["content"][0]["text"])["ultimo_dia_del_plazo"], "2027-01-25")
        r = _call("computar_plazo", {"fecha_surte_efectos": "mal", "dias": 1})
        self.assertTrue(r["isError"])
        with patch.dict(os.environ, SIN_CLAVES, clear=True):
            with self.assertRaises(aj.InvalidParams):
                _call("sanciones", {"nombre": "Juan"})

    def test_catalogo(self):
        r = aj.catalogo({})
        self.assertGreaterEqual(r["total"], 30)
        clientes = {spec["name"] for spec, _, _ in aj.TOOLS}
        for a in r["apis"]:
            if a["cliente"]:
                self.assertIn(a["cliente"], clientes)
        self.assertEqual({a["categoria"] for a in aj.catalogo({"categoria": "calendario"})["apis"]},
                         {"calendario"})

    def test_initialize(self):
        r = aj._handle_request({"method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
        self.assertEqual(r["protocolVersion"], "2024-11-05")
        self.assertEqual(r["serverInfo"]["name"], "apisjuridicas")


if __name__ == "__main__":
    unittest.main()
