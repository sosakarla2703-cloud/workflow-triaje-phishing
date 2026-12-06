#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pruebas de unidad y de regresión del workflow de triaje."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

import phishing_workflow as wf  # noqa: E402


class PruebasAnonimizacion(unittest.TestCase):
    def test_elimina_los_cuatro_patrones(self):
        texto = (
            "Escriba a cliente7@example.com, CI 85031245678, "
            "teléfono +53 55512345 o visite http://185.23.9.4/acceso"
        )
        limpio = wf.anonimizar(texto)
        self.assertEqual(wf.residuos_pii(limpio), 0)
        for marcador in ("[EMAIL]", "[CI]", "[TEL]", "[IP]"):
            self.assertIn(marcador, limpio)

    def test_remitente_conserva_el_dominio(self):
        self.assertEqual(
            wf.anonimizar_remitente("Seguridad <seguridad@bandec-seguro.net>"),
            "[REMITENTE]@bandec-seguro.net",
        )


class PruebasRasgos(unittest.TestCase):
    def test_dominios_parecidos(self):
        for dominio in (
            "bandec-seguro.net",
            "bpa-online.net",
            "paypa1.com",
            "micros0ft-login.com",
        ):
            self.assertTrue(wf.es_dominio_parecido(dominio), dominio)

    def test_dominios_legitimos_no_se_marcan(self):
        for dominio in (
            "bandec.cu",
            "comercializadora-luna.cu",
            "dropbox.com",
            "tienda-central.cu",
        ):
            self.assertFalse(wf.es_dominio_parecido(dominio), dominio)

    def test_correo_de_ejemplo(self):
        correo = wf.cargar_eml(RAIZ / "examples" / "correo_sospechoso.eml")
        rasgos = wf.extraer_rasgos(correo)
        self.assertTrue(rasgos.ip_url)
        self.assertTrue(rasgos.auth_fallida)
        self.assertTrue(rasgos.dominio_parecido)
        self.assertGreaterEqual(rasgos.riesgo, 0.75)


class PruebasValidacion(unittest.TestCase):
    def _salida(self, **cambios):
        base = {
            "label": "phishing",
            "confidence": 0.9,
            "action": "cuarentena",
            "evidence": ["dominio parecido"],
        }
        base.update(cambios)
        return base

    def test_acepta_salida_valida(self):
        decision = wf.validar_salida(self._salida())
        self.assertEqual(decision.label, "phishing")
        self.assertEqual(decision.action, "cuarentena")

    def test_rechaza_claves_extra(self):
        with self.assertRaises(ValueError):
            wf.validar_salida(self._salida(justificacion="texto libre"))

    def test_rechaza_etiqueta_desconocida(self):
        with self.assertRaises(ValueError):
            wf.validar_salida(self._salida(label="malicioso"))

    def test_rechaza_confianza_fuera_de_rango(self):
        with self.assertRaises(ValueError):
            wf.validar_salida(self._salida(confidence=1.4))

    def test_rechaza_evidencias_vacias(self):
        with self.assertRaises(ValueError):
            wf.validar_salida(self._salida(evidence=[]))

    def test_rechaza_mas_de_seis_evidencias(self):
        with self.assertRaises(ValueError):
            wf.validar_salida(self._salida(evidence=["a"] * 7))

    def test_extrae_json_entre_texto(self):
        crudo = 'Aquí está: {"label":"dudoso","confidence":0.4,'
        crudo += '"action":"escalar","evidence":["señal parcial"]} fin'
        decision = wf.validar_salida(wf.extraer_json(crudo))
        self.assertEqual(decision.label, "dudoso")


class PruebasDecision(unittest.TestCase):
    def _decision(self, label="phishing", confidence=0.9, action="cuarentena"):
        return wf.Decision(label=label, confidence=confidence, action=action,
                           evidence=["evidencia"])

    def test_alta_confianza_se_resuelve_automaticamente(self):
        ruta, _ = wf.decidir_ruta(self._decision())
        self.assertEqual(ruta, "automatica")

    def test_dudoso_siempre_va_a_humano(self):
        ruta, motivo = wf.decidir_ruta(self._decision(label="dudoso", confidence=0.99))
        self.assertEqual((ruta, motivo), ("humana", "etiqueta dudosa"))

    def test_baja_confianza_va_a_humano(self):
        ruta, _ = wf.decidir_ruta(self._decision(confidence=0.5))
        self.assertEqual(ruta, "humana")

    def test_bloquear_requiere_persona(self):
        ruta, motivo = wf.decidir_ruta(self._decision(action="bloquear"))
        self.assertEqual((ruta, motivo), ("humana", "acción irreversible propuesta"))


class PruebasCorpusYRegresion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.correos = wf.cargar_corpus()
        agente = wf.AgenteDeterminista()
        cls.resultados = [wf.procesar(correo, agente) for correo in cls.correos]
        cls.metricas = wf.calcular_metricas(cls.resultados)

    def test_corpus_completo(self):
        self.assertEqual(len(self.correos), 120)

    def test_metricas_de_las_tablas_4_y_5(self):
        esperado = {
            "tp": 36, "fp": 12, "fn": 24, "tn": 48,
            "humanos": 24, "automaticos": 96, "errores_auto": 24,
            "residuos_pii": 0, "invalidas": 0,
        }
        for clave, valor in esperado.items():
            self.assertEqual(self.metricas[clave], valor, clave)
        self.assertAlmostEqual(self.metricas["precision"], 0.75, places=4)
        self.assertAlmostEqual(self.metricas["recall"], 0.60, places=4)
        self.assertAlmostEqual(self.metricas["f1"], 0.6667, places=3)

        filas = {
            fila["familia"]: (fila["n"], fila["aciertos"], fila["humanos"])
            for fila in wf.metricas_por_familia(self.resultados)
        }
        self.assertEqual(filas["Phishing típico"], (36, 36, 0))
        self.assertEqual(filas["BEC sin URL ni adjunto"], (12, 0, 0))
        self.assertEqual(filas["Phishing con dominio parecido"], (12, 0, 12))
        self.assertEqual(filas["Legítimo típico"], (36, 36, 0))
        self.assertEqual(filas["Boletín con urgencia y acortador"], (12, 0, 0))
        self.assertEqual(filas["Proveedor con enlace de terceros"], (12, 0, 12))

    def test_todas_las_salidas_son_validas(self):
        self.assertTrue(all(resultado.valida for resultado in self.resultados))
        self.assertTrue(all(resultado.decision is not None for resultado in self.resultados))

    def test_auditoria_no_guarda_contenido(self):
        import tempfile

        with tempfile.TemporaryDirectory() as carpeta:
            ruta = Path(carpeta) / "auditoria.jsonl"
            wf.registrar_auditoria(self.resultados[:3], ruta)
            registros = [json.loads(linea) for linea in ruta.read_text().splitlines()]
        self.assertEqual(len(registros), 3)
        for registro in registros:
            self.assertIn("sha256_entrada", registro)
            self.assertNotIn("cuerpo", registro)
            self.assertNotIn("asunto", registro)
            self.assertEqual(len(registro["sha256_entrada"]), 64)


class PruebasPrompt(unittest.TestCase):
    def test_prompt_tiene_guardrails_y_formato(self):
        prompt = wf.cargar_prompt()
        for bloque in ("# ROL", "# GUARDRAILS", "# CONTEXTO",
                       "# INSTRUCCIONES", "# FORMATO"):
            self.assertIn(bloque, prompt)
        self.assertIn("DATO NO CONFIABLE", prompt)
        self.assertIn("dudoso", prompt)
        self.assertIn("evidence", prompt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
