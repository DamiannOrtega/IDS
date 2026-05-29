"""
threat_intel.py — Motor de Inteligencia de Amenazas
====================================================
NetSentinel IDS

Responsabilidades:
  - Consultar la API de AbuseIPDB para evaluar la reputación de IPs públicas
  - Mantener un caché local en memoria (TTL configurable) para evitar
    consultas repetidas a la API y respetar el límite de 1,000/día
  - Detectar IPs críticas (score > umbral) y disparar:
      1. Alerta por correo CRITICAL
      2. Inicio automático de análisis forense (WHOIS + RDAP)
  - Integración opcional con VirusTotal
  - Persistir todos los eventos en la base de datos SQLite

Límites de la API gratuita de AbuseIPDB:
  - 1,000 consultas por día
  - El caché en memoria mitiga este límite
  - Las IPs RFC 1918 y locales se excluyen automáticamente

Flujo:
  PacketSniffer._check_threat_intel(ip)
    └─► ThreatIntelEngine.check_ip(ip)
           ├─ ¿En caché? → retorna resultado cacheado
           ├─ ¿Es privada? → retorna None (ignorar)
           └─ Consulta AbuseIPDB API
                ├─ score < umbral → log INFO, guarda en DB
                └─ score ≥ umbral → log CRITICAL
                                   → alerta correo CRITICAL
                                   → ForensicEngine.run() [Fase 6]

Uso:
  from threat_intel import ThreatIntelEngine
  engine = ThreatIntelEngine(db=db, alert_engine=alert_engine)
  result = engine.check_ip("1.2.3.4")
"""

import os
import json
import time
import threading
import ipaddress
from datetime import datetime, timedelta
from typing import Optional

import requests
from requests.exceptions import RequestException, Timeout, ConnectionError

from utils import (
    setup_logger,
    is_private_ip,
    is_valid_ip,
    is_broadcast_ip,
    is_multicast_ip,
    get_timestamp,
    sanitize_for_log,
)

logger = setup_logger("threat_intel")


# ------------------------------------------------------------------ #
#  Categorías de AbuseIPDB (ID → Nombre)                              #
# ------------------------------------------------------------------ #
ABUSE_CATEGORIES = {
    1:  "DNS Compromise",
    2:  "DNS Poisoning",
    3:  "Fraud Orders",
    4:  "DDoS Attack",
    5:  "FTP Brute-Force",
    6:  "Ping of Death",
    7:  "Phishing",
    8:  "Fraud VoIP",
    9:  "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute-Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH Attack",
    23: "IoT Targeted",
}


class ThreatIntelResult:
    """
    Contenedor de resultado de una consulta de Threat Intelligence.
    Facilita el acceso a los campos más comunes del resultado.
    """

    __slots__ = [
        "ip", "abuse_score", "country_code", "isp", "domain",
        "usage_type", "categories", "category_names", "is_critical",
        "is_whitelisted", "source", "timestamp", "from_cache",
    ]

    def __init__(self, data: dict, source: str = "abuseipdb",
                 threshold: int = 50, from_cache: bool = False):
        """
        Construye el resultado desde el dict de respuesta de la API.

        Args:
            data:       Dict con los datos de la respuesta
            source:     Fuente de la inteligencia ('abuseipdb', 'virustotal')
            threshold:  Umbral para considerar una IP crítica
            from_cache: True si el resultado viene del caché local
        """
        self.ip             = data.get("ipAddress", "")
        self.abuse_score    = int(data.get("abuseConfidenceScore", 0))
        self.country_code   = data.get("countryCode", "")
        self.isp            = data.get("isp", "")
        self.domain         = data.get("domain", "")
        self.usage_type     = data.get("usageType", "")
        self.is_whitelisted = data.get("isWhitelisted", False)
        self.source         = source
        self.timestamp      = get_timestamp()
        self.from_cache     = from_cache

        # Categorías de abuso
        raw_cats = data.get("reports", [])
        if isinstance(raw_cats, list):
            # Formato extendido (maxAgeInDays=90)
            cat_ids = set()
            for report in raw_cats:
                for cat_id in report.get("categories", []):
                    cat_ids.add(cat_id)
            self.categories = list(cat_ids)
        else:
            self.categories = data.get("categories", [])

        # Convertir IDs a nombres legibles
        self.category_names = [
            ABUSE_CATEGORIES.get(c, f"Category-{c}")
            for c in self.categories
        ]

        # Determinar criticidad
        self.is_critical = self.abuse_score >= threshold

    def to_dict(self) -> dict:
        """Serializa el resultado a dict para guardar en DB."""
        return {
            "ip":           self.ip,
            "abuse_score":  self.abuse_score,
            "country_code": self.country_code,
            "isp":          self.isp,
            "domain":       self.domain,
            "usage_type":   self.usage_type,
            "categories":   self.category_names,
            "is_critical":  self.is_critical,
            "source":       self.source,
            "timestamp":    self.timestamp,
        }

    def __repr__(self) -> str:
        return (
            f"<ThreatIntelResult ip={self.ip} "
            f"score={self.abuse_score} "
            f"critical={self.is_critical} "
            f"cache={self.from_cache}>"
        )


class _CacheEntry:
    """Entrada del caché de IPs consultadas con TTL."""

    __slots__ = ["result", "expires_at"]

    def __init__(self, result: Optional[ThreatIntelResult], ttl_seconds: int):
        self.result     = result
        self.expires_at = datetime.now() + timedelta(seconds=ttl_seconds)

    @property
    def is_expired(self) -> bool:
        return datetime.now() > self.expires_at


class ThreatIntelEngine:
    """
    Motor principal de Threat Intelligence.

    Consulta AbuseIPDB (y opcionalmente VirusTotal) para evaluar
    la reputación de IPs públicas capturadas en la red.

    El caché en memoria reduce drásticamente el número de llamadas
    a la API, especialmente para IPs de CDNs o servidores populares
    que pueden aparecer miles de veces en una sesión.
    """

    # URL base de AbuseIPDB v2
    ABUSEIPDB_URL  = "https://api.abuseipdb.com/api/v2/check"
    VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

    def __init__(self,
                 db=None,
                 alert_engine=None,
                 forensic_engine=None):
        """
        Inicializa el motor de Threat Intelligence.

        Args:
            db:             Instancia de Database (inyectada desde main.py)
            alert_engine:   Instancia de AlertEngine (inyectada desde main.py)
            forensic_engine: Instancia de ForensicEngine (Fase 6, opcional)
        """
        # Dependencias inyectadas
        self.db              = db
        self.alert_engine    = alert_engine
        self.forensic_engine = forensic_engine   # Se asigna en Fase 6

        # API Keys desde variables de entorno
        self._abuseipdb_key  = os.environ.get("ABUSEIPDB_API_KEY", "")
        self._virustotal_key = os.environ.get("VIRUSTOTAL_API_KEY", "")

        # Configuración
        self._threshold       = int(os.environ.get("ABUSE_SCORE_THRESHOLD", "50"))
        self._cache_ttl       = int(os.environ.get("THREAT_CACHE_TTL", "300"))
        self._vt_enabled      = (
            bool(self._virustotal_key) and
            os.environ.get("VIRUSTOTAL_ENABLED", "false").lower() == "true"
        )

        # Caché de IPs: {ip: _CacheEntry}
        self._cache: dict[str, _CacheEntry] = {}
        self._cache_lock = threading.Lock()

        # Estadísticas de sesión
        self._stats = {
            "queries_api":      0,    # Consultas reales a la API
            "queries_cache":    0,    # Consultas servidas desde caché
            "critical_found":   0,    # IPs críticas detectadas
            "errors":           0,    # Errores de API
            "cache_hits":       0,
            "cache_misses":     0,
        }
        self._stats_lock = threading.Lock()

        # Rate limiting simple: máximo N requests/minuto para no abusar la API
        self._request_times: list = []
        self._rate_limit = int(os.environ.get("THREAT_MAX_RPM", "10"))

        # Verificar configuración
        if not self._abuseipdb_key:
            logger.warning(
                "⚠ ABUSEIPDB_API_KEY no configurada. "
                "La detección de amenazas estará DESACTIVADA. "
                "Regístrate gratis en https://www.abuseipdb.com/register"
            )
            self._enabled = False
        else:
            self._enabled = True
            logger.info(
                f"ThreatIntelEngine listo | "
                f"Umbral: {self._threshold}/100 | "
                f"Cache TTL: {self._cache_ttl}s | "
                f"Rate limit: {self._rate_limit} req/min | "
                f"VirusTotal: {'✓' if self._vt_enabled else '✗'}"
            )

    # ------------------------------------------------------------------ #
    #  Método principal: check_ip                                          #
    # ------------------------------------------------------------------ #

    def check_ip(self, ip: str) -> Optional[ThreatIntelResult]:
        """
        Evalúa la reputación de una IP pública.
        Es el método principal que llama PacketSniffer.

        Flujo:
          1. Validación básica (privada, broadcast, multicast, inválida)
          2. Consultar caché
          3. Consultar API (AbuseIPDB + VirusTotal opcional)
          4. Guardar en caché y DB
          5. Si es crítica: alerta + forense

        Args:
            ip: Dirección IPv4 a evaluar

        Returns:
            ThreatIntelResult si la consulta fue exitosa
            None si la IP fue ignorada (privada, inválida) o hubo error
        """
        if not self._enabled:
            return None

        # ── Validaciones de exclusión ──
        if not self._should_check(ip):
            return None

        # ── Consultar caché primero ──
        cached = self._get_from_cache(ip)
        if cached is not None:
            with self._stats_lock:
                self._stats["queries_cache"] += 1
                self._stats["cache_hits"] += 1
            return cached

        with self._stats_lock:
            self._stats["cache_misses"] += 1

        # ── Rate limiting ──
        if not self._check_rate_limit():
            logger.debug(f"Rate limit alcanzado, saltando consulta para {ip}")
            return None

        # ── Consultar AbuseIPDB ──
        result = self._query_abuseipdb(ip)

        if result is None:
            # Si falló AbuseIPDB, intentar VirusTotal como fallback
            if self._vt_enabled:
                result = self._query_virustotal(ip)

        if result is None:
            # Guardar entrada negativa en caché (TTL corto: 60s)
            # para evitar reintentar IPs que fallaron
            self._set_cache(ip, None, ttl=60)
            return None

        # ── Guardar en caché ──
        self._set_cache(ip, result)

        # ── Guardar en DB ──
        if self.db:
            try:
                self.db.insert_threat_event(
                    ip=result.ip,
                    abuse_score=result.abuse_score,
                    country_code=result.country_code,
                    isp=result.isp,
                    categories=result.category_names,
                    usage_type=result.usage_type,
                    domain=result.domain,
                    source=result.source,
                    is_critical=result.is_critical,
                )
            except Exception as e:
                logger.error(f"Error guardando threat event en DB: {e}")

        # ── Actualizar estadísticas ──
        with self._stats_lock:
            self._stats["queries_api"] += 1
            if result.is_critical:
                self._stats["critical_found"] += 1

        # ── Log del resultado ──
        self._log_result(result)

        # ── Acciones si es crítica ──
        if result.is_critical:
            self._handle_critical(result)

        return result

    # ------------------------------------------------------------------ #
    #  Validaciones de IP                                                  #
    # ------------------------------------------------------------------ #

    def _should_check(self, ip: str) -> bool:
        """
        Determina si una IP debe ser consultada en la API.
        Retorna False para IPs que no tienen sentido consultar.
        """
        if not ip or not is_valid_ip(ip):
            return False

        if is_private_ip(ip):
            return False

        if is_broadcast_ip(ip) or is_multicast_ip(ip):
            return False

        # Evitar consultar IPs de servidores DNS públicos conocidos
        # que saturarían el límite de API con falsos negativos
        _WELL_KNOWN_SAFE = {
            "8.8.8.8", "8.8.4.4",           # Google DNS
            "1.1.1.1", "1.0.0.1",           # Cloudflare DNS
            "9.9.9.9", "149.112.112.112",    # Quad9 DNS
            "208.67.222.222",                 # OpenDNS
        }
        if ip in _WELL_KNOWN_SAFE:
            return False

        return True

    # ------------------------------------------------------------------ #
    #  Consulta AbuseIPDB                                                  #
    # ------------------------------------------------------------------ #

    def _query_abuseipdb(self, ip: str) -> Optional[ThreatIntelResult]:
        """
        Realiza la consulta a la API de AbuseIPDB v2.

        Endpoint: GET https://api.abuseipdb.com/api/v2/check
        Parámetros:
          - ipAddress:    IP a consultar
          - maxAgeInDays: Considerar reportes de los últimos N días (90)
          - verbose:      Incluir detalles de cada reporte

        Returns:
            ThreatIntelResult con los datos de la IP
            None si hubo error en la consulta
        """
        headers = {
            "Key":    self._abuseipdb_key,
            "Accept": "application/json",
        }
        params = {
            "ipAddress":    ip,
            "maxAgeInDays": "90",
            "verbose":      "",   # Sin detalles de reportes individuales
        }

        try:
            logger.debug(f"Consultando AbuseIPDB para: {ip}")

            response = requests.get(
                self.ABUSEIPDB_URL,
                headers=headers,
                params=params,
                timeout=10,
            )

            # ── Manejo de errores HTTP ──
            if response.status_code == 401:
                logger.error(
                    "Error 401 AbuseIPDB: API Key inválida. "
                    "Verifica ABUSEIPDB_API_KEY en .env"
                )
                self._enabled = False  # Desactivar para no seguir fallando
                return None

            if response.status_code == 429:
                logger.warning(
                    "Error 429 AbuseIPDB: Límite de consultas alcanzado. "
                    "Plan gratuito: 1,000 consultas/día. "
                    "El módulo de Threat Intel se pausará 5 minutos."
                )
                # Desactivar temporalmente por 5 minutos
                threading.Timer(300, self._re_enable).start()
                self._enabled = False
                return None

            if response.status_code == 422:
                logger.debug(f"IP {ip} rechazada por AbuseIPDB (puede ser inválida o privada)")
                return None

            if response.status_code != 200:
                logger.warning(
                    f"AbuseIPDB retornó código {response.status_code} para {ip}"
                )
                with self._stats_lock:
                    self._stats["errors"] += 1
                return None

            # ── Parsear respuesta JSON ──
            data = response.json()
            ip_data = data.get("data", {})

            if not ip_data:
                logger.debug(f"AbuseIPDB: Sin datos para {ip}")
                return None

            result = ThreatIntelResult(
                data=ip_data,
                source="abuseipdb",
                threshold=self._threshold,
                from_cache=False,
            )

            return result

        except Timeout:
            logger.warning(f"Timeout consultando AbuseIPDB para {ip} (>10s)")
            with self._stats_lock:
                self._stats["errors"] += 1
            return None

        except ConnectionError:
            logger.warning(
                f"Sin conexión a internet. No se pudo consultar AbuseIPDB para {ip}. "
                "Verifica la conexión de red del sistema."
            )
            with self._stats_lock:
                self._stats["errors"] += 1
            return None

        except RequestException as e:
            logger.error(f"Error de red consultando AbuseIPDB para {ip}: {e}")
            with self._stats_lock:
                self._stats["errors"] += 1
            return None

        except (json.JSONDecodeError, KeyError) as e:
            logger.error(f"Error parseando respuesta de AbuseIPDB para {ip}: {e}")
            return None

    # ------------------------------------------------------------------ #
    #  Consulta VirusTotal (opcional)                                       #
    # ------------------------------------------------------------------ #

    def _query_virustotal(self, ip: str) -> Optional[ThreatIntelResult]:
        """
        Consulta VirusTotal como fuente alternativa de Threat Intelligence.
        Solo se usa si VIRUSTOTAL_API_KEY está configurada y
        VIRUSTOTAL_ENABLED=true en .env

        Returns:
            ThreatIntelResult adaptado desde la respuesta de VT
            None si hubo error o VT está desactivado
        """
        if not self._vt_enabled or not self._virustotal_key:
            return None

        headers = {
            "x-apikey": self._virustotal_key,
            "Accept":   "application/json",
        }

        try:
            url = self.VIRUSTOTAL_URL.format(ip=ip)
            response = requests.get(url, headers=headers, timeout=10)

            if response.status_code != 200:
                logger.debug(f"VirusTotal: código {response.status_code} para {ip}")
                return None

            data = response.json()
            attrs = data.get("data", {}).get("attributes", {})

            # Calcular score equivalente a AbuseIPDB (0-100)
            stats  = attrs.get("last_analysis_stats", {})
            total  = sum(stats.values()) or 1
            malicious = stats.get("malicious", 0) + stats.get("suspicious", 0)
            vt_score  = int((malicious / total) * 100)

            # Adaptar al formato interno
            adapted = {
                "ipAddress":           ip,
                "abuseConfidenceScore": vt_score,
                "countryCode":         attrs.get("country", ""),
                "isp":                 attrs.get("as_owner", ""),
                "domain":              "",
                "usageType":           "",
                "isWhitelisted":       False,
                "reports":             [],
            }

            result = ThreatIntelResult(
                data=adapted,
                source="virustotal",
                threshold=self._threshold,
                from_cache=False,
            )

            logger.debug(
                f"VirusTotal | {ip} | Score: {vt_score}/100 | "
                f"Malicious: {malicious}/{total}"
            )

            return result

        except Exception as e:
            logger.debug(f"Error consultando VirusTotal para {ip}: {e}")
            return None

    # ------------------------------------------------------------------ #
    #  Manejo de IPs críticas                                              #
    # ------------------------------------------------------------------ #

    def _handle_critical(self, result: ThreatIntelResult):
        """
        Acciones automáticas cuando se detecta una IP crítica:
          1. Log de alerta en consola
          2. Envío de correo CRITICAL
          3. Inicio de análisis forense (si ForensicEngine está disponible)

        Args:
            result: ThreatIntelResult con score >= umbral
        """
        logger.warning(
            f"[red]🔴 IP CRÍTICA DETECTADA[/red] | "
            f"IP: [bold red]{result.ip}[/bold red] | "
            f"Score: {result.abuse_score}/100 | "
            f"País: {result.country_code} | "
            f"ISP: {sanitize_for_log(result.isp)} | "
            f"Categorías: {', '.join(result.category_names[:3]) if result.category_names else 'N/A'}"
        )

        # ── Alerta por correo CRITICAL ──
        if self.alert_engine:
            self.alert_engine.send_threat_critical(
                ip=result.ip,
                abuse_score=result.abuse_score,
                country=result.country_code,
                isp=result.isp,
                categories=result.category_names,
                usage_type=result.usage_type,
            )

        # ── Análisis forense automático ──
        if self.forensic_engine:
            thread = threading.Thread(
                target=self._run_forensic,
                args=(result,),
                daemon=True,
                name=f"Forensic-{result.ip}",
            )
            thread.start()
        else:
            logger.info(
                f"[dim]ForensicEngine no disponible (Fase 6). "
                f"WHOIS/RDAP no se ejecutará para {result.ip}[/dim]"
            )

    def _run_forensic(self, result: ThreatIntelResult):
        """
        Inicia el análisis forense para una IP crítica.
        Se ejecuta en hilo separado.
        """
        try:
            forensic_data = self.forensic_engine.run(ip=result.ip)
            if forensic_data and self.alert_engine:
                self.alert_engine.send_forensic_report(
                    ip=result.ip,
                    abuse_score=result.abuse_score,
                    org=forensic_data.get("org", "N/A"),
                    asn=forensic_data.get("asn", "N/A"),
                    country=forensic_data.get("country", "N/A"),
                    abuse_email=forensic_data.get("abuse_email", "N/A"),
                    whois_summary=forensic_data.get("whois_raw", ""),
                )
        except Exception as e:
            logger.error(f"Error en análisis forense para {result.ip}: {e}")

    # ------------------------------------------------------------------ #
    #  Caché                                                               #
    # ------------------------------------------------------------------ #

    def _get_from_cache(self, ip: str) -> Optional[ThreatIntelResult]:
        """
        Busca una IP en el caché local.

        Returns:
            ThreatIntelResult si existe y no ha expirado
            None si no está en caché o expiró
        """
        with self._cache_lock:
            entry = self._cache.get(ip)
            if entry is None:
                return None
            if entry.is_expired:
                del self._cache[ip]
                return None
            # Marcar como proveniente de caché
            if entry.result:
                entry.result.from_cache = True
            return entry.result

    def _set_cache(self, ip: str,
                   result: Optional[ThreatIntelResult],
                   ttl: int = None):
        """
        Guarda un resultado en el caché.

        Args:
            ip:     IP consultada
            result: Resultado de la consulta (puede ser None para IPs que fallaron)
            ttl:    TTL en segundos (si None, usa self._cache_ttl)
        """
        ttl = ttl or self._cache_ttl
        with self._cache_lock:
            self._cache[ip] = _CacheEntry(result=result, ttl_seconds=ttl)

    def clear_cache(self):
        """Limpia todo el caché (útil para pruebas o reinicio de sesión)."""
        with self._cache_lock:
            self._cache.clear()
        logger.info("Caché de Threat Intelligence limpiado.")

    def get_cache_size(self) -> int:
        """Retorna el número de entradas activas en el caché."""
        with self._cache_lock:
            return sum(1 for e in self._cache.values() if not e.is_expired)

    # ------------------------------------------------------------------ #
    #  Rate limiting                                                       #
    # ------------------------------------------------------------------ #

    def _check_rate_limit(self) -> bool:
        """
        Implementa rate limiting simple: máximo N requests por minuto.
        Registra cada request y elimina los que tienen más de 60 segundos.

        Returns:
            True si se puede hacer la request
            False si se excede el límite
        """
        now = time.time()
        # Limpiar entradas más viejas que 1 minuto
        self._request_times = [t for t in self._request_times if now - t < 60]

        if len(self._request_times) >= self._rate_limit:
            return False

        self._request_times.append(now)
        return True

    def _re_enable(self):
        """Re-activa el motor después del cooldown por rate limit."""
        self._enabled = True
        logger.info("ThreatIntelEngine re-activado después del cooldown.")

    # ------------------------------------------------------------------ #
    #  Consultas manuales                                                  #
    # ------------------------------------------------------------------ #

    def check_ip_force(self, ip: str) -> Optional[ThreatIntelResult]:
        """
        Fuerza una consulta a la API ignorando el caché.
        Útil para verificaciones manuales desde la CLI.

        Args:
            ip: IP a consultar

        Returns:
            ThreatIntelResult o None
        """
        with self._cache_lock:
            self._cache.pop(ip, None)   # Eliminar del caché
        return self.check_ip(ip)

    def get_cached_threats(self, critical_only: bool = False) -> list:
        """
        Retorna todas las entradas del caché que tengan resultado.

        Args:
            critical_only: Si True, solo retorna IPs críticas

        Returns:
            Lista de ThreatIntelResult
        """
        results = []
        with self._cache_lock:
            for entry in self._cache.values():
                if entry.result and not entry.is_expired:
                    if critical_only and not entry.result.is_critical:
                        continue
                    results.append(entry.result)
        return results

    # ------------------------------------------------------------------ #
    #  Logging de resultados                                               #
    # ------------------------------------------------------------------ #

    def _log_result(self, result: ThreatIntelResult):
        """
        Registra el resultado de Threat Intelligence en el log.
        El nivel de log varía según el score.
        """
        cache_str = "[dim](caché)[/dim]" if result.from_cache else ""
        cats_str  = (
            ", ".join(result.category_names[:2]) + ("..." if len(result.category_names) > 2 else "")
            if result.category_names else "Ninguna"
        )

        if result.is_critical:
            logger.warning(
                f"[red]🔴 AMENAZA[/red] | "
                f"IP: {result.ip} | "
                f"Score: [bold red]{result.abuse_score}/100[/bold red] | "
                f"País: {result.country_code} | "
                f"Cats: {cats_str} {cache_str}"
            )
        elif result.abuse_score >= 25:
            logger.info(
                f"[yellow]🟡 SOSPECHOSA[/yellow] | "
                f"IP: {result.ip} | "
                f"Score: {result.abuse_score}/100 | "
                f"País: {result.country_code} {cache_str}"
            )
        else:
            logger.debug(
                f"[green]🟢 LIMPIA[/green] | "
                f"IP: {result.ip} | "
                f"Score: {result.abuse_score}/100 {cache_str}"
            )

    # ------------------------------------------------------------------ #
    #  Estadísticas y estado                                               #
    # ------------------------------------------------------------------ #

    def get_stats(self) -> dict:
        """
        Retorna las estadísticas del motor para el dashboard.

        Returns:
            Dict con contadores de la sesión
        """
        with self._stats_lock:
            stats = self._stats.copy()
        stats["cache_size"]   = self.get_cache_size()
        stats["enabled"]      = self._enabled
        stats["threshold"]    = self._threshold
        stats["cache_ttl"]    = self._cache_ttl
        stats["vt_enabled"]   = self._vt_enabled
        return stats

    def __repr__(self) -> str:
        stats = self.get_stats()
        return (
            f"<ThreatIntelEngine "
            f"enabled={self._enabled} "
            f"threshold={self._threshold} "
            f"cache_size={stats['cache_size']} "
            f"api_calls={stats['queries_api']} "
            f"critical={stats['critical_found']}>"
        )
