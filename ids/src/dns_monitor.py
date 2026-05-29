"""
dns_monitor.py — Monitor de Sitios Web (DNS + HTTP)
====================================================
NetSentinel IDS

Responsabilidades:
  - Recibir consultas DNS y peticiones HTTP desde el packet_sniffer
  - Mantener contadores en memoria de dominios consultados
  - Detectar dominios en la blacklist y generar alertas
  - Proveer historial de navegación por IP
  - Generar reportes CSV con toda la actividad DNS/HTTP
  - Exponer estadísticas para el dashboard de Rich

Flujo de datos:
  PacketSniffer
    ├─ _handle_dns()  → DNSMonitor.on_dns_query()
    └─ _handle_http() → DNSMonitor.on_http_request()
                              │
                    ┌─────────▼──────────┐
                    │    DNSMonitor      │
                    │  - contadores      │
                    │  - historial       │
                    │  - blacklist check │
                    └─────────┬──────────┘
                              │
                    ┌─────────▼──────────┐
                    │  Database (SQLite) │
                    │  + CSV Reports     │
                    └────────────────────┘

Uso:
  from dns_monitor import DNSMonitor
  monitor = DNSMonitor(db=db, blacklist_path="config/blacklist.json")
  monitor.on_dns_query(src_ip="192.168.1.5", domain="example.com", query_type="A")
"""

import json
import threading
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from utils import (
    setup_logger,
    generate_csv,
    get_timestamp,
    get_timestamp_for_filename,
    sanitize_for_log,
    is_private_ip,
)

logger = setup_logger("dns_monitor")


class DNSMonitor:
    """
    Monitor de actividad DNS y HTTP de la red.

    Mantiene en memoria:
      - Contador global de consultas por dominio
      - Historial de consultas por IP de origen
      - Conjunto de dominios ya alertados (cooldown)

    Todo se persiste simultáneamente en SQLite a través del objeto db.
    """

    def __init__(self,
                 db=None,
                 alert_engine=None,
                 blacklist_path: str = "config/blacklist.json",
                 reports_dir: str = "reports"):
        """
        Inicializa el monitor DNS.

        Args:
            db:             Instancia de Database (inyectada desde main.py)
            alert_engine:   Instancia de AlertEngine (inyectada desde main.py)
            blacklist_path: Ruta al archivo blacklist.json
            reports_dir:    Directorio donde guardar los reportes CSV
        """
        self.db            = db
        self.alert_engine  = alert_engine
        self.reports_dir   = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        # ── Contadores en memoria (thread-safe) ──────────────────────
        self._lock = threading.Lock()

        # Contador global: {dominio: cantidad_de_consultas}
        self._domain_counter: Counter = Counter()

        # Historial por IP: {src_ip: [(timestamp, domain, query_type)]}
        self._ip_history: defaultdict = defaultdict(list)

        # Contador de peticiones HTTP: {host: count}
        self._http_counter: Counter = Counter()

        # Conjunto de dominios ya alertados (cooldown)
        self._alerted_domains: set = set()

        # ── Blacklist ─────────────────────────────────────────────────
        self._blacklist_domains: set = set()
        self._blacklist_ips: set = set()
        self._suspicious_keywords: list = []
        self._load_blacklist(blacklist_path)

        # ── Estadísticas de sesión ────────────────────────────────────
        self._stats = {
            "dns_queries_total":    0,
            "http_requests_total":  0,
            "unique_domains":       0,
            "blacklist_hits":       0,
            "unique_src_ips":       0,
        }

        logger.info(
            f"DNSMonitor inicializado | "
            f"Blacklist: {len(self._blacklist_domains)} dominios | "
            f"Keywords: {len(self._suspicious_keywords)}"
        )

    # ------------------------------------------------------------------ #
    #  Carga de blacklist                                                  #
    # ------------------------------------------------------------------ #

    def _load_blacklist(self, blacklist_path: str):
        """
        Carga la lista negra de dominios e IPs desde el JSON.

        Args:
            blacklist_path: Ruta al archivo blacklist.json
        """
        try:
            path = Path(blacklist_path)
            if not path.exists():
                logger.warning(f"Blacklist no encontrada: {blacklist_path}")
                return

            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)

            self._blacklist_domains = set(
                d.lower().strip() for d in data.get("blocked_domains", [])
            )
            self._blacklist_ips = set(
                ip.strip() for ip in data.get("blocked_ips", [])
            )
            self._suspicious_keywords = [
                kw.lower() for kw in data.get("suspicious_keywords", [])
            ]

            logger.info(
                f"Blacklist cargada: "
                f"{len(self._blacklist_domains)} dominios bloqueados | "
                f"{len(self._blacklist_ips)} IPs bloqueadas | "
                f"{len(self._suspicious_keywords)} keywords sospechosas"
            )

        except json.JSONDecodeError as e:
            logger.error(f"Error de sintaxis en blacklist.json: {e}")
        except Exception as e:
            logger.error(f"Error cargando blacklist: {e}")

    # ------------------------------------------------------------------ #
    #  Callbacks del PacketSniffer                                         #
    # ------------------------------------------------------------------ #

    def on_dns_query(self, src_ip: str, domain: str, query_type: str = "A"):
        """
        Callback invocado por PacketSniffer cuando captura una consulta DNS.

        Proceso:
          1. Normalizar dominio
          2. Actualizar contadores en memoria
          3. Verificar contra blacklist
          4. Log en consola
          5. Persistir en DB (ya lo hizo el sniffer, aquí solo actualizamos memoria)

        Args:
            src_ip:     IP del cliente que hizo la consulta
            domain:     Dominio consultado (ej: "google.com")
            query_type: Tipo de registro DNS (A, AAAA, MX, CNAME...)
        """
        if not domain:
            return

        domain = domain.lower().strip().rstrip(".")

        # Filtrar dominios locales
        if self._is_local_domain(domain):
            return

        timestamp = get_timestamp()

        with self._lock:
            # Actualizar contadores
            self._domain_counter[domain] += 1
            self._stats["dns_queries_total"] += 1
            self._stats["unique_domains"] = len(self._domain_counter)
            self._stats["unique_src_ips"] = len(self._ip_history)

            # Registrar en historial por IP
            self._ip_history[src_ip].append({
                "timestamp":  timestamp,
                "domain":     domain,
                "query_type": query_type,
                "type":       "DNS",
            })

            # Mantener historial acotado: últimas 500 entradas por IP
            if len(self._ip_history[src_ip]) > 500:
                self._ip_history[src_ip] = self._ip_history[src_ip][-500:]

        # Log con nivel según importancia
        count = self._domain_counter[domain]
        if count == 1:
            # Primera vez que se ve este dominio: loguear siempre
            logger.info(
                f"[cyan]DNS[/cyan] | {src_ip} → [bold]{domain}[/bold] "
                f"({query_type}) [dim]#nuevo[/dim]"
            )
        elif count % 50 == 0:
            # Cada 50 consultas al mismo dominio: recordatorio
            logger.debug(
                f"[cyan]DNS[/cyan] | {src_ip} → {domain} ({query_type}) "
                f"[dim]#{count} veces[/dim]"
            )

        # Verificar contra blacklist
        self._check_blacklist(src_ip=src_ip, domain=domain, event_type="DNS")

    def on_http_request(self, src_ip: str, host: str, method: str = "GET"):
        """
        Callback invocado por PacketSniffer cuando captura una petición HTTP.

        Args:
            src_ip:  IP del cliente
            host:    Host header de la petición HTTP (dominio o IP)
            method:  Método HTTP (GET, POST, etc.)
        """
        if not host:
            return

        host = host.lower().strip()

        with self._lock:
            self._http_counter[host] += 1
            self._stats["http_requests_total"] += 1

        logger.debug(
            f"[magenta]HTTP[/magenta] | {src_ip} → [bold]{host}[/bold] [{method}]"
        )

        # Verificar host contra blacklist
        self._check_blacklist(src_ip=src_ip, domain=host, event_type="HTTP")

    # ------------------------------------------------------------------ #
    #  Verificación de blacklist                                           #
    # ------------------------------------------------------------------ #

    def _check_blacklist(self, src_ip: str, domain: str, event_type: str):
        """
        Verifica si un dominio está en la blacklist o contiene keywords sospechosas.
        Genera alerta si se detecta una coincidencia.

        Args:
            src_ip:     IP del cliente que hizo la consulta
            domain:     Dominio a verificar
            event_type: 'DNS' | 'HTTP'
        """
        domain_lower = domain.lower()
        hit_reason = None

        # Verificación exacta en blacklist
        if domain_lower in self._blacklist_domains:
            hit_reason = f"Dominio en blacklist: {domain}"

        # Verificación de subdominios (ej: blacklist tiene 'evil.com',
        # se captura 'sub.evil.com')
        elif not hit_reason:
            for blocked in self._blacklist_domains:
                if domain_lower.endswith(f".{blocked}") or domain_lower == blocked:
                    hit_reason = f"Subdominio de dominio bloqueado: {blocked}"
                    break

        # Verificación de keywords sospechosas
        elif not hit_reason:
            for keyword in self._suspicious_keywords:
                if keyword in domain_lower:
                    hit_reason = f"Keyword sospechosa detectada: '{keyword}'"
                    break

        if not hit_reason:
            return  # Dominio limpio

        # ── Actualizar estadísticas ──
        with self._lock:
            self._stats["blacklist_hits"] += 1

        # ── Log de alerta ──
        logger.warning(
            f"[red]⚠ BLACKLIST HIT[/red] | "
            f"IP: {src_ip} | Dominio: {domain} | "
            f"Razón: {hit_reason} | Evento: {event_type}"
        )

        # ── Cooldown: no enviar correo duplicado por el mismo dominio ──
        cooldown_key = f"{src_ip}_{domain_lower}"
        with self._lock:
            if cooldown_key in self._alerted_domains:
                return
            self._alerted_domains.add(cooldown_key)

        # ── Alerta por correo ──
        if self.alert_engine:
            self._send_blacklist_alert(
                src_ip=src_ip,
                domain=domain,
                reason=hit_reason,
                event_type=event_type
            )

    def _send_blacklist_alert(self, src_ip: str, domain: str,
                               reason: str, event_type: str):
        """
        Envía una alerta por correo cuando se detecta un dominio en blacklist.
        Se ejecuta en un hilo separado para no bloquear el monitor.
        """
        import threading

        def _send():
            subject = (
                f"[NetSentinel IDS] ⚠ DOMINIO BLOQUEADO: {domain} — {src_ip}"
            )

            body_header = self.alert_engine._build_header(
                "WARNING", "Acceso a Dominio Bloqueado Detectado"
            )
            body = body_header + f"""
<table style="{self.alert_engine._TABLE_STYLE}">
  <tr><td style="{self.alert_engine._TD_LABEL}">Dominio</td>
      <td style="{self.alert_engine._TD_VALUE}">
        <b style="color:#e74c3c;">{domain}</b>
      </td></tr>
  <tr><td style="{self.alert_engine._TD_LABEL}">IP Origen</td>
      <td style="{self.alert_engine._TD_VALUE}">{src_ip}</td></tr>
  <tr><td style="{self.alert_engine._TD_LABEL}">Tipo de Evento</td>
      <td style="{self.alert_engine._TD_VALUE}">{event_type}</td></tr>
  <tr><td style="{self.alert_engine._TD_LABEL}">Motivo del Bloqueo</td>
      <td style="{self.alert_engine._TD_VALUE}">{reason}</td></tr>
  <tr><td style="{self.alert_engine._TD_LABEL}">Total Consultas</td>
      <td style="{self.alert_engine._TD_VALUE}">
        {self._domain_counter.get(domain.lower(), 1)}
      </td></tr>
  <tr><td style="{self.alert_engine._TD_LABEL}">Timestamp</td>
      <td style="{self.alert_engine._TD_VALUE}">{get_timestamp()}</td></tr>
</table>

<p style="color:#e67e22;font-weight:bold;">
  ⚠ Un dispositivo en tu red intentó acceder a un dominio marcado como
  sospechoso o bloqueado en la configuración del IDS.
</p>
<p>
  Revisa el historial completo en:
  <code>reports/dns_queries_*.csv</code>
</p>
"""
            body += self.alert_engine._build_footer()
            self.alert_engine._send_email(subject, body)

        threading.Thread(target=_send, daemon=True, name=f"DNS-Alert-{domain}").start()

    # ------------------------------------------------------------------ #
    #  Consultas de estadísticas                                           #
    # ------------------------------------------------------------------ #

    def get_top_domains(self, n: int = 10) -> list:
        """
        Retorna los N dominios más consultados en esta sesión.

        Args:
            n: Número de dominios a retornar

        Returns:
            Lista de dicts: [{"domain": "...", "count": N, "rank": i}, ...]
        """
        with self._lock:
            top = self._domain_counter.most_common(n)
        return [
            {"rank": i + 1, "domain": domain, "count": count}
            for i, (domain, count) in enumerate(top)
        ]

    def get_top_http_hosts(self, n: int = 10) -> list:
        """
        Retorna los N hosts HTTP más visitados.

        Returns:
            Lista de dicts: [{"host": "...", "count": N}, ...]
        """
        with self._lock:
            top = self._http_counter.most_common(n)
        return [
            {"rank": i + 1, "host": host, "count": count}
            for i, (host, count) in enumerate(top)
        ]

    def get_ip_history(self, src_ip: str, limit: int = 50) -> list:
        """
        Retorna el historial de consultas DNS/HTTP de una IP específica.

        Args:
            src_ip: IP del cliente
            limit:  Máximo de entradas a retornar

        Returns:
            Lista de dicts con los eventos más recientes
        """
        with self._lock:
            history = self._ip_history.get(src_ip, [])
            return list(reversed(history[-limit:]))

    def get_all_active_ips(self) -> list:
        """
        Retorna todas las IPs que han generado tráfico DNS/HTTP.

        Returns:
            Lista de strings con IPs únicas
        """
        with self._lock:
            return list(self._ip_history.keys())

    def get_stats(self) -> dict:
        """
        Retorna las estadísticas del monitor para el dashboard.

        Returns:
            Dict con contadores de la sesión actual
        """
        with self._lock:
            stats = self._stats.copy()
            stats["unique_domains"]    = len(self._domain_counter)
            stats["unique_src_ips"]    = len(self._ip_history)
            stats["top_domain"]        = self._domain_counter.most_common(1)[0][0] \
                                          if self._domain_counter else "N/A"
            stats["top_domain_count"]  = self._domain_counter.most_common(1)[0][1] \
                                          if self._domain_counter else 0
        return stats

    def search_domain(self, query: str) -> list:
        """
        Busca dominios que contengan el string dado.

        Args:
            query: String a buscar en los dominios registrados

        Returns:
            Lista de dicts con dominios y conteos que coinciden
        """
        query = query.lower()
        with self._lock:
            matches = [
                {"domain": d, "count": c}
                for d, c in self._domain_counter.items()
                if query in d
            ]
        return sorted(matches, key=lambda x: x["count"], reverse=True)

    # ------------------------------------------------------------------ #
    #  Generación de reportes CSV                                          #
    # ------------------------------------------------------------------ #

    def export_dns_csv(self, filename: str = None) -> str:
        """
        Exporta el historial completo de consultas DNS a un archivo CSV.
        Lee desde la base de datos para obtener todos los registros.

        Args:
            filename: Nombre del archivo (opcional, se genera automáticamente)

        Returns:
            Ruta del archivo CSV generado, o "" si hubo error
        """
        if not self.db:
            logger.warning("No hay base de datos configurada para exportar CSV.")
            return ""

        if filename is None:
            filename = f"dns_queries_{get_timestamp_for_filename()}.csv"

        filepath = str(self.reports_dir / filename)

        try:
            data = self.db.get_all_dns_for_export()
            if not data:
                logger.info("No hay consultas DNS para exportar.")
                return ""

            success = generate_csv(data, filepath)
            if success:
                logger.info(
                    f"[green]✓[/green] CSV DNS exportado: "
                    f"[cyan]{filepath}[/cyan] ({len(data)} registros)"
                )
                return filepath
            return ""

        except Exception as e:
            logger.error(f"Error exportando CSV DNS: {e}")
            return ""

    def export_top_domains_csv(self, n: int = 100) -> str:
        """
        Exporta el ranking de dominios más visitados a CSV.

        Args:
            n: Número de dominios a incluir

        Returns:
            Ruta del archivo CSV generado
        """
        filename = f"top_domains_{get_timestamp_for_filename()}.csv"
        filepath = str(self.reports_dir / filename)

        with self._lock:
            data = [
                {
                    "rank":    i + 1,
                    "domain":  domain,
                    "count":   count,
                    "source":  "DNS+HTTP",
                }
                for i, (domain, count) in enumerate(
                    self._domain_counter.most_common(n)
                )
            ]

        if not data:
            logger.info("No hay dominios registrados para exportar.")
            return ""

        success = generate_csv(data, filepath)
        if success:
            logger.info(
                f"[green]✓[/green] Top dominios exportado: "
                f"[cyan]{filepath}[/cyan] ({len(data)} dominios)"
            )
            return filepath
        return ""

    def export_ip_activity_csv(self) -> str:
        """
        Exporta el resumen de actividad por IP de origen a CSV.
        Útil para identificar qué dispositivos generan más tráfico.

        Returns:
            Ruta del archivo CSV generado
        """
        filename = f"ip_activity_{get_timestamp_for_filename()}.csv"
        filepath = str(self.reports_dir / filename)

        with self._lock:
            data = []
            for ip, events in self._ip_history.items():
                data.append({
                    "src_ip":           ip,
                    "total_events":     len(events),
                    "dns_queries":      sum(1 for e in events if e["type"] == "DNS"),
                    "http_requests":    sum(1 for e in events if e["type"] == "HTTP"),
                    "unique_domains":   len({e["domain"] for e in events}),
                    "first_seen":       events[0]["timestamp"] if events else "",
                    "last_seen":        events[-1]["timestamp"] if events else "",
                })

        if not data:
            return ""

        data.sort(key=lambda x: x["total_events"], reverse=True)
        success = generate_csv(data, filepath)
        if success:
            logger.info(
                f"[green]✓[/green] Actividad por IP exportada: "
                f"[cyan]{filepath}[/cyan] ({len(data)} IPs)"
            )
            return filepath
        return ""

    def export_all_reports(self) -> dict:
        """
        Genera todos los reportes CSV de una sola vez.
        Llamado automáticamente al salir del IDS.

        Returns:
            Dict con rutas de los archivos generados:
            {"dns": "...", "top_domains": "...", "ip_activity": "..."}
        """
        logger.info("Generando reportes DNS/HTTP...")
        return {
            "dns":         self.export_dns_csv(),
            "top_domains": self.export_top_domains_csv(),
            "ip_activity": self.export_ip_activity_csv(),
        }

    # ------------------------------------------------------------------ #
    #  Display en consola (Rich)                                           #
    # ------------------------------------------------------------------ #

    def print_top_domains_table(self, n: int = 10):
        """
        Imprime una tabla Rich con los dominios más visitados.
        Puede llamarse mientras el IDS está activo para ver el estado.
        """
        from rich.table import Table
        from rich import box
        from utils import console

        top = self.get_top_domains(n)
        if not top:
            console.print("[dim]Sin consultas DNS registradas aún.[/dim]")
            return

        table = Table(
            title=f"🌐 Top {n} Dominios Más Consultados",
            box=box.ROUNDED,
            border_style="magenta",
            title_style="bold magenta",
            show_lines=True,
        )
        table.add_column("Rank",      style="dim white",  justify="center", width=6)
        table.add_column("Dominio",   style="bold white",  no_wrap=True)
        table.add_column("Consultas", style="bold cyan",   justify="right",  width=12)
        table.add_column("Tipo",      style="dim",         justify="center", width=8)

        for row in top:
            rank = row["rank"]
            medal = "🥇" if rank == 1 else ("🥈" if rank == 2 else ("🥉" if rank == 3 else f"#{rank}"))
            # Determinar si está en blacklist
            is_blocked = row["domain"] in self._blacklist_domains
            domain_display = f"[red]{row['domain']}[/red] ⛔" if is_blocked else row["domain"]
            table.add_row(
                medal,
                domain_display,
                str(row["count"]),
                "HTTP" if row["domain"] in self._http_counter else "DNS"
            )

        console.print(table)

    def print_ip_history_table(self, src_ip: str, limit: int = 20):
        """
        Imprime el historial de consultas de una IP específica.

        Args:
            src_ip: IP a consultar
            limit:  Número máximo de eventos a mostrar
        """
        from rich.table import Table
        from rich import box
        from utils import console

        history = self.get_ip_history(src_ip, limit=limit)
        if not history:
            console.print(f"[dim]Sin historial para la IP: {src_ip}[/dim]")
            return

        table = Table(
            title=f"📋 Historial de Navegación — {src_ip}",
            box=box.SIMPLE_HEAVY,
            border_style="cyan",
            title_style="bold cyan",
        )
        table.add_column("Timestamp",   style="dim",       no_wrap=True, width=25)
        table.add_column("Dominio",     style="bold white", no_wrap=True)
        table.add_column("Tipo Query",  style="cyan",       width=10)
        table.add_column("Protocolo",   style="magenta",    width=8)

        for event in history:
            table.add_row(
                event.get("timestamp", ""),
                event.get("domain", ""),
                event.get("query_type", ""),
                event.get("type", "DNS"),
            )

        console.print(table)

    # ------------------------------------------------------------------ #
    #  Helpers privados                                                    #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _is_local_domain(domain: str) -> bool:
        """
        Filtra dominios que no son de interés para el monitoreo:
          - .local (mDNS / Bonjour)
          - .arpa  (resolución inversa PTR)
          - .lan   (redes locales)
          - Cadenas muy cortas (1-2 chars)

        Returns:
            True si el dominio debe ser ignorado
        """
        if len(domain) < 3:
            return True

        local_suffixes = (
            ".local", ".arpa", ".lan", ".internal",
            ".home", ".localdomain", ".corp",
        )
        return any(domain.endswith(suffix) for suffix in local_suffixes)

    def __repr__(self) -> str:
        stats = self.get_stats()
        return (
            f"<DNSMonitor "
            f"dns={stats['dns_queries_total']} "
            f"http={stats['http_requests_total']} "
            f"domains={stats['unique_domains']} "
            f"ips={stats['unique_src_ips']}>"
        )
