"""
forensic.py — Automatización Forense (WHOIS + RDAP)
=====================================================
NetSentinel IDS

Responsabilidades:
  - Ejecutar consultas WHOIS automatizadas sobre IPs críticas
  - Consultar la API RDAP (Registration Data Access Protocol) para obtener
    información estructurada y confiable del propietario de la IP
  - Extraer información clave: organización, ASN, país, email de abuso
  - Guardar los reportes forenses en la base de datos SQLite
  - Enviar correo con el reporte forense completo

¿Por qué WHOIS + RDAP?
  - WHOIS es el estándar histórico, pero su formato es no estructurado
  - RDAP es el sucesor moderno de WHOIS con respuestas JSON estandarizadas
  - Usar ambos maximiza la información extraída:
      * RDAP → datos estructurados y fiables (ASN, org, abuse email)
      * WHOIS → texto completo para el reporte adjunto al correo

Flujo de invocación:
  ThreatIntelEngine._handle_critical(result)
    └─► ForensicEngine.run(ip)  [en hilo separado]
           ├─ run_whois(ip)     → texto plano del WHOIS
           ├─ run_rdap(ip)      → JSON estructurado de RDAP
           ├─ build_report(ip)  → combina ambas fuentes
           ├─ db.insert_forensic_report()
           └─ alert_engine.send_forensic_report()

APIs utilizadas:
  RDAP ARIN:   https://rdap.arin.net/registry/ip/{ip}
  RDAP LACNIC: https://rdap.lacnic.net/rdap/ip/{ip}
  RDAP RIPE:   https://rdap.db.ripe.net/ip/{ip}
  RDAP APNIC:  https://rdap.apnic.net/ip/{ip}
  Fallback:    https://rdap.org/ip/{ip}  (router multi-RIR)

Uso:
  from forensic import ForensicEngine
  engine = ForensicEngine(db=db, alert_engine=alert_engine)
  report = engine.run(ip="1.2.3.4")
"""

import json
import threading
import re
from datetime import datetime
from typing import Optional
from pathlib import Path

import requests
from requests.exceptions import RequestException, Timeout

try:
    import whois as python_whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

from utils import (
    setup_logger,
    get_timestamp,
    get_timestamp_for_filename,
    is_private_ip,
    is_valid_ip,
    sanitize_for_log,
)

logger = setup_logger("forensic")


class ForensicReport:
    """
    Contenedor de un reporte forense completo para una IP.
    Agrega datos de WHOIS y RDAP en un único objeto.
    """

    __slots__ = [
        "ip", "timestamp", "org", "asn", "asn_description",
        "country", "abuse_email", "registrar", "network_name",
        "whois_raw", "rdap_raw", "rdap_source",
        "success", "error_message",
    ]

    def __init__(self, ip: str):
        self.ip              = ip
        self.timestamp       = get_timestamp()
        self.org             = ""
        self.asn             = ""
        self.asn_description = ""
        self.country         = ""
        self.abuse_email     = ""
        self.registrar       = ""
        self.network_name    = ""
        self.whois_raw       = ""
        self.rdap_raw        = {}
        self.rdap_source     = ""
        self.success         = False
        self.error_message   = ""

    def to_dict(self) -> dict:
        """Serializa el reporte para guardar en DB."""
        return {
            "ip":              self.ip,
            "timestamp":       self.timestamp,
            "org":             self.org,
            "asn":             self.asn,
            "asn_description": self.asn_description,
            "country":         self.country,
            "abuse_email":     self.abuse_email,
            "whois_raw":       self.whois_raw,
            "rdap_raw":        self.rdap_raw,
        }

    def summary(self) -> str:
        """Retorna un resumen de texto del reporte."""
        lines = [
            f"IP:              {self.ip}",
            f"Timestamp:       {self.timestamp}",
            f"Organización:    {self.org or 'N/A'}",
            f"Red:             {self.network_name or 'N/A'}",
            f"ASN:             {self.asn or 'N/A'} — {self.asn_description or ''}",
            f"País:            {self.country or 'N/A'}",
            f"Email de Abuso:  {self.abuse_email or 'N/A'}",
            f"Registrador:     {self.registrar or 'N/A'}",
            f"Fuente RDAP:     {self.rdap_source or 'N/A'}",
        ]
        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            f"<ForensicReport ip={self.ip} "
            f"org={self.org!r} "
            f"asn={self.asn!r} "
            f"success={self.success}>"
        )


class ForensicEngine:
    """
    Motor de análisis forense automatizado.

    Para cada IP crítica detectada por ThreatIntelEngine:
      1. Ejecuta WHOIS (texto libre) via python-whois
      2. Consulta RDAP (JSON estructurado) en múltiples RIRs
      3. Extrae: org, ASN, país, email de abuso
      4. Persiste en DB
      5. Envía correo forense completo
    """

    # RIR (Regional Internet Registry) endpoints en orden de consulta
    RDAP_ENDPOINTS = [
        ("RDAP.org (multi-RIR)",  "https://rdap.org/ip/{ip}"),
        ("ARIN",                   "https://rdap.arin.net/registry/ip/{ip}"),
        ("LACNIC",                 "https://rdap.lacnic.net/rdap/ip/{ip}"),
        ("RIPE NCC",               "https://rdap.db.ripe.net/ip/{ip}"),
        ("APNIC",                  "https://rdap.apnic.net/ip/{ip}"),
        ("AFRINIC",                "https://rdap.afrinic.net/rdap/ip/{ip}"),
    ]

    def __init__(self, db=None, alert_engine=None, reports_dir: str = "reports"):
        """
        Inicializa el motor forense.

        Args:
            db:           Instancia de Database (inyectada desde main.py)
            alert_engine: Instancia de AlertEngine (inyectada desde main.py)
            reports_dir:  Directorio para guardar reportes en texto
        """
        self.db           = db
        self.alert_engine = alert_engine
        self.reports_dir  = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        # Estadísticas
        self._stats = {
            "total_analyzed": 0,
            "rdap_success":   0,
            "whois_success":  0,
            "errors":         0,
        }
        self._stats_lock = threading.Lock()

        # Set de IPs ya analizadas (evita duplicados)
        self._analyzed_ips: set = set()
        self._analyzed_lock = threading.Lock()

        if not WHOIS_AVAILABLE:
            logger.warning(
                "python-whois no disponible. "
                "Instala con: pip3 install python-whois. "
                "El análisis WHOIS estará desactivado."
            )

        logger.info(
            f"ForensicEngine inicializado | "
            f"WHOIS: {'✓' if WHOIS_AVAILABLE else '✗'} | "
            f"RDAP endpoints: {len(self.RDAP_ENDPOINTS)}"
        )

    # ------------------------------------------------------------------ #
    #  Método principal: run()                                             #
    # ------------------------------------------------------------------ #

    def run(self, ip: str, abuse_score: int = 0) -> Optional[dict]:
        """
        Ejecuta el análisis forense completo para una IP.
        Es el punto de entrada que llama ThreatIntelEngine.

        Garantiza que cada IP se analice solo una vez por sesión
        (cooldown interno para evitar duplicados).

        Args:
            ip:          IP a investigar
            abuse_score: Score de AbuseIPDB para incluir en el reporte

        Returns:
            Dict con los datos del reporte forense, o None si hubo error
        """
        if not is_valid_ip(ip) or is_private_ip(ip):
            logger.debug(f"ForensicEngine: IP ignorada (privada/inválida): {ip}")
            return None

        # Deduplicación por sesión
        with self._analyzed_lock:
            if ip in self._analyzed_ips:
                logger.debug(f"ForensicEngine: {ip} ya fue analizada en esta sesión.")
                return None
            self._analyzed_ips.add(ip)

        logger.info(f"🔬 Iniciando análisis forense para: [bold]{ip}[/bold]")

        report = ForensicReport(ip=ip)

        # ── Paso 1: RDAP (fuente primaria — JSON estructurado) ──
        rdap_data = self._query_rdap(ip)
        if rdap_data:
            self._parse_rdap(rdap_data, report)
            with self._stats_lock:
                self._stats["rdap_success"] += 1

        # ── Paso 2: WHOIS (fuente secundaria — texto libre) ──
        whois_text = self._query_whois(ip)
        if whois_text:
            report.whois_raw = whois_text
            # Solo parsear WHOIS si RDAP no dio información completa
            if not report.org or not report.abuse_email:
                self._parse_whois_text(whois_text, report)
            with self._stats_lock:
                self._stats["whois_success"] += 1

        # Marcar como exitoso si al menos uno funcionó
        report.success = bool(rdap_data or whois_text)

        if not report.success:
            report.error_message = "No se pudo obtener información de RDAP ni WHOIS"
            logger.warning(f"ForensicEngine: Sin datos para {ip}")
            with self._stats_lock:
                self._stats["errors"] += 1
        else:
            logger.info(
                f"✅ Análisis forense completado para {ip} | "
                f"Org: {report.org or 'N/A'} | "
                f"ASN: {report.asn or 'N/A'} | "
                f"País: {report.country or 'N/A'} | "
                f"Abuse email: {report.abuse_email or 'N/A'}"
            )

        # ── Paso 3: Guardar en DB ──
        if self.db:
            try:
                self.db.insert_forensic_report(
                    ip=report.ip,
                    org=report.org,
                    asn=report.asn,
                    asn_description=report.asn_description,
                    country=report.country,
                    abuse_email=report.abuse_email,
                    whois_raw=report.whois_raw,
                    rdap_raw=report.rdap_raw,
                )
            except Exception as e:
                logger.error(f"Error guardando reporte forense en DB: {e}")

        # ── Paso 4: Guardar reporte de texto ──
        self._save_text_report(report, abuse_score=abuse_score)

        # ── Paso 5: Enviar correo forense ──
        if self.alert_engine and report.success:
            self.alert_engine.send_forensic_report(
                ip=report.ip,
                abuse_score=abuse_score,
                org=report.org or "N/A",
                asn=report.asn or "N/A",
                country=report.country or "N/A",
                abuse_email=report.abuse_email or "N/A",
                whois_summary=report.whois_raw[:3000] if report.whois_raw else "No disponible",
            )

        with self._stats_lock:
            self._stats["total_analyzed"] += 1

        return report.to_dict() if report.success else None

    # ------------------------------------------------------------------ #
    #  RDAP — Registration Data Access Protocol                            #
    # ------------------------------------------------------------------ #

    def _query_rdap(self, ip: str) -> Optional[dict]:
        """
        Consulta la API RDAP para obtener información estructurada de la IP.
        Itera sobre múltiples endpoints RIR hasta obtener respuesta exitosa.

        RDAP retorna JSON estandarizado por RFC 9083, mucho más confiable
        que el formato libre de WHOIS.

        Args:
            ip: IP a consultar

        Returns:
            Dict con la respuesta RDAP, o None si todos los endpoints fallaron
        """
        headers = {
            "Accept":     "application/rdap+json, application/json",
            "User-Agent": "NetSentinel-IDS/1.0 (Academic IDS Project)",
        }

        for rir_name, endpoint_template in self.RDAP_ENDPOINTS:
            url = endpoint_template.format(ip=ip)
            try:
                logger.debug(f"Consultando RDAP ({rir_name}): {url}")
                response = requests.get(url, headers=headers, timeout=10)

                if response.status_code == 200:
                    data = response.json()
                    logger.debug(f"RDAP exitoso via {rir_name} para {ip}")
                    return {"_source": rir_name, **data}

                elif response.status_code in (301, 302):
                    # RDAP redirect: el RIR correcto está en otro servidor
                    redirect_url = response.headers.get("Location", "")
                    if redirect_url:
                        try:
                            r2 = requests.get(
                                redirect_url, headers=headers, timeout=10
                            )
                            if r2.status_code == 200:
                                data = r2.json()
                                return {"_source": f"{rir_name} (redirect)", **data}
                        except Exception:
                            pass

                elif response.status_code == 404:
                    logger.debug(f"RDAP: {ip} no encontrada en {rir_name}")
                    continue

            except Timeout:
                logger.debug(f"Timeout en RDAP {rir_name} para {ip}")
                continue
            except RequestException as e:
                logger.debug(f"Error en RDAP {rir_name} para {ip}: {e}")
                continue
            except (json.JSONDecodeError, ValueError) as e:
                logger.debug(f"Error parseando RDAP de {rir_name} para {ip}: {e}")
                continue

        logger.warning(f"RDAP: No se pudo obtener información para {ip} en ningún RIR")
        return None

    def _parse_rdap(self, data: dict, report: ForensicReport):
        """
        Extrae los campos relevantes de la respuesta RDAP.

        La estructura RDAP (RFC 9083) contiene:
          - name:    Nombre de la red
          - country: Código de país ISO
          - entities: Lista de entidades (org, abuse contact, registrar)
            - roles:  ["registrant", "abuse", "administrative", "technical"]
            - vcardArray: Datos de contacto en formato vCard

        Args:
            data:   Dict con la respuesta RDAP
            report: ForensicReport a completar
        """
        report.rdap_raw    = data
        report.rdap_source = data.get("_source", "RDAP")

        # Nombre de la red
        report.network_name = data.get("name", "")

        # País
        report.country = data.get("country", "")

        # Parsear entidades (organizaciones y contactos)
        entities = data.get("entities", [])
        self._parse_rdap_entities(entities, report)

        # Buscar información de ASN en los autnums asociados
        autnums = data.get("autnums", [])
        if autnums:
            autnum = autnums[0]
            report.asn             = f"AS{autnum.get('startAutnum', '')}"
            report.asn_description = autnum.get("name", "")

        # Parsear campo cidr0_cidrs (ARIN específico)
        if not report.country:
            # Intentar extraer país del handle
            handle = data.get("handle", "")
            if "-ARIN" in handle:
                report.rdap_source = f"{report.rdap_source} (ARIN)"

    def _parse_rdap_entities(self, entities: list, report: ForensicReport):
        """
        Extrae org, abuse email y ASN de las entidades RDAP.
        Las entidades pueden estar anidadas (entities dentro de entities).

        Args:
            entities: Lista de objetos entity del RDAP
            report:   ForensicReport a completar
        """
        for entity in entities:
            roles = entity.get("roles", [])
            vcard = entity.get("vcardArray", [])

            # Extraer nombre/org del vCard
            name = self._extract_vcard_field(vcard, "fn")
            org  = self._extract_vcard_field(vcard, "org")

            # Email de la entidad
            email = self._extract_vcard_field(vcard, "email")

            # Asignar según el rol
            if "registrant" in roles or "registrar" in roles:
                if org:
                    report.org = org
                elif name and not report.org:
                    report.org = name
                if email and not report.abuse_email:
                    report.abuse_email = email

            if "abuse" in roles:
                if email:
                    report.abuse_email = email
                if name and not report.org:
                    report.org = name

            if "technical" in roles or "administrative" in roles:
                if name and not report.org:
                    report.org = name

            # Sub-entidades anidadas (RDAP puede anidar entidades)
            sub_entities = entity.get("entities", [])
            if sub_entities:
                self._parse_rdap_entities(sub_entities, report)

            # Buscar abuse en remarks
            remarks = entity.get("remarks", [])
            for remark in remarks:
                desc = " ".join(remark.get("description", []))
                email_match = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", desc)
                if email_match and not report.abuse_email:
                    report.abuse_email = email_match.group()

    @staticmethod
    def _extract_vcard_field(vcard: list, field_name: str) -> str:
        """
        Extrae un campo específico de un array vCard (formato jCard).
        El formato es: ["vcard", [[field, params, type, value], ...]]

        Args:
            vcard:      Array vcardArray del RDAP
            field_name: Nombre del campo (fn, org, email, adr, tel)

        Returns:
            Valor del campo como string, o "" si no existe
        """
        if not vcard or len(vcard) < 2:
            return ""

        try:
            # vcard[1] es la lista de campos
            for field in vcard[1]:
                if not isinstance(field, list) or len(field) < 4:
                    continue
                name = str(field[0]).lower()
                if name == field_name.lower():
                    value = field[3]
                    if isinstance(value, list):
                        return " ".join(str(v) for v in value if v).strip()
                    return str(value).strip()
        except (IndexError, TypeError, AttributeError):
            pass

        return ""

    # ------------------------------------------------------------------ #
    #  WHOIS                                                               #
    # ------------------------------------------------------------------ #

    def _query_whois(self, ip: str) -> Optional[str]:
        """
        Ejecuta una consulta WHOIS para la IP dada.
        Usa python-whois si está disponible.

        Args:
            ip: IP a consultar

        Returns:
            Texto completo del WHOIS como string, o None si falló
        """
        if not WHOIS_AVAILABLE:
            return None

        try:
            logger.debug(f"Ejecutando WHOIS para: {ip}")
            w = python_whois.whois(ip)

            # python-whois puede retornar None o un objeto vacío
            if w is None:
                return None

            # Convertir a texto
            whois_text = str(w)

            # Verificar que tiene contenido útil
            if len(whois_text.strip()) < 50:
                return None

            logger.debug(f"WHOIS exitoso para {ip} ({len(whois_text)} chars)")
            return whois_text

        except Exception as e:
            logger.debug(f"Error en WHOIS para {ip}: {type(e).__name__}: {e}")
            return None

    def _parse_whois_text(self, whois_text: str, report: ForensicReport):
        """
        Extrae información clave del texto libre de WHOIS cuando
        RDAP no proporcionó datos completos.

        Patrones buscados (case-insensitive):
          - OrgName / org / Organization / organisation
          - Country / country-code
          - OrgAbuseEmail / abuse-mailbox / e-mail
          - OriginAS / origin / aut-num

        Args:
            whois_text: Texto completo del WHOIS
            report:     ForensicReport a completar con los datos extraídos
        """
        lines = whois_text.split("\n")

        for line in lines:
            line = line.strip()
            if not line or line.startswith("%") or line.startswith("#"):
                continue

            # Separar clave y valor
            if ":" not in line:
                continue

            key, _, value = line.partition(":")
            key   = key.strip().lower()
            value = value.strip()

            if not value:
                continue

            # Organización
            if not report.org and key in (
                "orgname", "org-name", "organization", "organisation",
                "owner", "responsible",
            ):
                report.org = sanitize_for_log(value, max_length=100)

            # País
            if not report.country and key in (
                "country", "country-code", "address.country",
            ):
                report.country = value.upper()[:2]

            # Email de abuso
            if not report.abuse_email and key in (
                "orgabuseemail", "abuse-mailbox", "orgtechemail",
                "abuse-c",
            ):
                # Validar que parece un email
                if "@" in value:
                    report.abuse_email = sanitize_for_log(value, max_length=100)

            # ASN
            if not report.asn and key in (
                "originas", "origin", "aut-num", "as-number",
            ):
                asn_raw = value.upper().replace("AS", "").strip()
                if asn_raw.isdigit():
                    report.asn = f"AS{asn_raw}"

        # Búsqueda adicional de emails con regex si aún no tenemos abuse email
        if not report.abuse_email:
            abuse_pattern = re.compile(
                r"abuse.*?:\s*([\w.+-]+@[\w-]+\.[\w.]+)",
                re.IGNORECASE
            )
            match = abuse_pattern.search(whois_text)
            if match:
                report.abuse_email = match.group(1)

    # ------------------------------------------------------------------ #
    #  Guardado de reportes en texto                                       #
    # ------------------------------------------------------------------ #

    def _save_text_report(self, report: ForensicReport, abuse_score: int = 0):
        """
        Guarda el reporte forense completo como archivo de texto en reports/.
        Útil para revisión manual sin necesidad de abrir la DB.

        Args:
            report:      ForensicReport completo
            abuse_score: Score de AbuseIPDB del evento que disparó el forense
        """
        timestamp_file = get_timestamp_for_filename()
        filename = f"forensic_{report.ip.replace('.', '_')}_{timestamp_file}.txt"
        filepath = self.reports_dir / filename

        try:
            content_lines = [
                "=" * 70,
                "NETSENTINEL IDS — REPORTE FORENSE AUTOMÁTICO",
                "=" * 70,
                f"Generado:        {report.timestamp}",
                f"Versión IDS:     1.0",
                "",
                "─" * 70,
                "DATOS DE LA IP INVESTIGADA",
                "─" * 70,
                report.summary(),
                f"AbuseIPDB Score: {abuse_score}/100",
                "",
                "─" * 70,
                "DATOS RDAP",
                "─" * 70,
            ]

            # Agregar campos clave del RDAP de forma legible
            if report.rdap_raw:
                rdap_fields = {
                    "Fuente":        report.rdap_raw.get("_source", ""),
                    "Handle":        report.rdap_raw.get("handle", ""),
                    "Nombre Red":    report.rdap_raw.get("name", ""),
                    "Tipo":          report.rdap_raw.get("type", ""),
                    "Start IP":      report.rdap_raw.get("startAddress", ""),
                    "End IP":        report.rdap_raw.get("endAddress", ""),
                    "País":          report.rdap_raw.get("country", ""),
                }
                for field, value in rdap_fields.items():
                    if value:
                        content_lines.append(f"{field:16} {value}")
            else:
                content_lines.append("Sin datos RDAP disponibles.")

            content_lines += [
                "",
                "─" * 70,
                "WHOIS COMPLETO",
                "─" * 70,
            ]

            if report.whois_raw:
                content_lines.append(report.whois_raw)
            else:
                content_lines.append("Sin datos WHOIS disponibles.")

            content_lines += [
                "",
                "=" * 70,
                "FIN DEL REPORTE FORENSE",
                "=" * 70,
            ]

            filepath.write_text(
                "\n".join(content_lines),
                encoding="utf-8"
            )

            logger.info(
                f"[green]✓[/green] Reporte forense guardado: "
                f"[cyan]{filepath}[/cyan]"
            )

        except IOError as e:
            logger.error(f"Error guardando reporte forense para {report.ip}: {e}")

    # ------------------------------------------------------------------ #
    #  Consultas manuales                                                  #
    # ------------------------------------------------------------------ #

    def analyze_ip(self, ip: str, abuse_score: int = 0,
                   force: bool = False) -> Optional[dict]:
        """
        Analiza una IP forense manualmente desde la CLI.
        Permite forzar el re-análisis aunque ya esté en el set de analizadas.

        Args:
            ip:          IP a analizar
            abuse_score: Score de AbuseIPDB (para el reporte)
            force:       Si True, analiza aunque ya fue analizada en esta sesión

        Returns:
            Dict con el reporte, o None si hubo error
        """
        if force:
            with self._analyzed_lock:
                self._analyzed_ips.discard(ip)

        return self.run(ip=ip, abuse_score=abuse_score)

    def get_whois_only(self, ip: str) -> str:
        """
        Retorna solo el texto WHOIS sin análisis completo.
        Útil para debugging.

        Returns:
            Texto WHOIS o mensaje de error
        """
        result = self._query_whois(ip)
        return result or f"Sin datos WHOIS para {ip}"

    def get_rdap_only(self, ip: str) -> dict:
        """
        Retorna solo el JSON RDAP sin análisis completo.
        Útil para debugging.

        Returns:
            Dict RDAP o dict vacío
        """
        return self._query_rdap(ip) or {}

    # ------------------------------------------------------------------ #
    #  Estadísticas                                                        #
    # ------------------------------------------------------------------ #

    def get_stats(self) -> dict:
        """Retorna las estadísticas del motor forense."""
        with self._stats_lock:
            stats = self._stats.copy()
        with self._analyzed_lock:
            stats["ips_analyzed_session"] = len(self._analyzed_ips)
        return stats

    def __repr__(self) -> str:
        stats = self.get_stats()
        return (
            f"<ForensicEngine "
            f"analyzed={stats['total_analyzed']} "
            f"rdap={stats['rdap_success']} "
            f"whois={stats['whois_success']} "
            f"errors={stats['errors']}>"
        )
