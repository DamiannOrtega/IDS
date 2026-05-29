"""
database.py — Módulo de Persistencia SQLite
============================================
NetSentinel IDS

Responsabilidades:
  - Crear y mantener la base de datos SQLite
  - Proveer funciones de inserción y consulta para todos los módulos
  - Gestionar la conexión de forma thread-safe

Tablas:
  1. violations      → Violaciones de whitelist (IP/MAC no autorizadas)
  2. dns_queries     → Consultas DNS capturadas
  3. http_requests   → Peticiones HTTP capturadas
  4. threat_events   → IPs maliciosas detectadas por Threat Intel
  5. forensic_reports → Resultados de WHOIS / RDAP

Uso:
  from database import Database
  db = Database()
  db.init_db()
"""

import sqlite3
import json
import os
import threading
from datetime import datetime


class Database:
    """
    Clase principal de persistencia SQLite para NetSentinel IDS.
    Usa threading.Lock para garantizar acceso seguro desde múltiples hilos.
    """

    # ------------------------------------------------------------------ #
    #  DDL — Definición de tablas                                          #
    # ------------------------------------------------------------------ #
    SCHEMA = """
    -- ----------------------------------------------------------------
    -- Tabla 1: Violaciones de whitelist
    -- ----------------------------------------------------------------
    CREATE TABLE IF NOT EXISTS violations (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT    NOT NULL,
        src_ip      TEXT,
        src_mac     TEXT,
        dst_ip      TEXT,
        protocol    TEXT,
        reason      TEXT,       -- 'IP_NOT_AUTHORIZED' | 'MAC_NOT_AUTHORIZED'
        alerted     INTEGER DEFAULT 0,
        raw_info    TEXT        -- JSON con info adicional del paquete
    );

    -- ----------------------------------------------------------------
    -- Tabla 2: Consultas DNS capturadas
    -- ----------------------------------------------------------------
    CREATE TABLE IF NOT EXISTS dns_queries (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT    NOT NULL,
        src_ip      TEXT,
        domain      TEXT,
        query_type  TEXT,       -- 'A', 'AAAA', 'MX', 'CNAME', etc.
        response_ip TEXT        -- IP resuelta (si se captura respuesta)
    );

    -- ----------------------------------------------------------------
    -- Tabla 3: Peticiones HTTP capturadas (puerto 80)
    -- ----------------------------------------------------------------
    CREATE TABLE IF NOT EXISTS http_requests (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT    NOT NULL,
        src_ip      TEXT,
        dst_ip      TEXT,
        dst_port    INTEGER DEFAULT 80,
        host        TEXT,
        method      TEXT,       -- 'GET', 'POST', etc.
        path        TEXT
    );

    -- ----------------------------------------------------------------
    -- Tabla 4: Eventos de Threat Intelligence
    -- ----------------------------------------------------------------
    CREATE TABLE IF NOT EXISTS threat_events (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp       TEXT    NOT NULL,
        ip              TEXT    NOT NULL,
        abuse_score     INTEGER,
        country_code    TEXT,
        isp             TEXT,
        domain          TEXT,
        categories      TEXT,   -- JSON array: ["Hacking", "Spam", ...]
        usage_type      TEXT,
        source          TEXT    DEFAULT 'abuseipdb',
        is_critical     INTEGER DEFAULT 0   -- 1 si supera el umbral
    );

    -- ----------------------------------------------------------------
    -- Tabla 5: Reportes forenses (WHOIS + RDAP)
    -- ----------------------------------------------------------------
    CREATE TABLE IF NOT EXISTS forensic_reports (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp       TEXT    NOT NULL,
        ip              TEXT    NOT NULL,
        org             TEXT,
        asn             TEXT,
        asn_description TEXT,
        country         TEXT,
        abuse_email     TEXT,
        whois_raw       TEXT,   -- Texto completo del WHOIS
        rdap_raw        TEXT    -- JSON completo de RDAP
    );

    -- ----------------------------------------------------------------
    -- Índices para consultas frecuentes
    -- ----------------------------------------------------------------
    CREATE INDEX IF NOT EXISTS idx_violations_ip
        ON violations(src_ip);

    CREATE INDEX IF NOT EXISTS idx_violations_timestamp
        ON violations(timestamp);

    CREATE INDEX IF NOT EXISTS idx_dns_domain
        ON dns_queries(domain);

    CREATE INDEX IF NOT EXISTS idx_dns_timestamp
        ON dns_queries(timestamp);

    CREATE INDEX IF NOT EXISTS idx_threat_ip
        ON threat_events(ip);

    CREATE INDEX IF NOT EXISTS idx_forensic_ip
        ON forensic_reports(ip);
    """

    def __init__(self, db_path: str = "ids.db"):
        """
        Inicializa la conexión a la base de datos.

        Args:
            db_path: Ruta al archivo SQLite. Se crea automáticamente si no existe.
        """
        self.db_path = db_path
        self._local = threading.local()   # Conexión por hilo (thread-safe)
        self._lock = threading.Lock()     # Lock para operaciones críticas
        self.init_db()

    # ------------------------------------------------------------------ #
    #  Gestión de conexión                                                 #
    # ------------------------------------------------------------------ #

    def _get_conn(self) -> sqlite3.Connection:
        """
        Retorna una conexión SQLite única por hilo.
        Usa sqlite3.Row para acceso por nombre de columna.
        """
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._local.conn.row_factory = sqlite3.Row
            # WAL mode: mejor rendimiento con lecturas/escrituras concurrentes
            self._local.conn.execute("PRAGMA journal_mode=WAL;")
            self._local.conn.execute("PRAGMA foreign_keys=ON;")
        return self._local.conn

    @property
    def conn(self) -> sqlite3.Connection:
        return self._get_conn()

    # ------------------------------------------------------------------ #
    #  Inicialización del esquema                                          #
    # ------------------------------------------------------------------ #

    def init_db(self):
        """
        Crea todas las tablas e índices si no existen.
        Es seguro llamar múltiples veces (usa CREATE TABLE IF NOT EXISTS).
        """
        with self._lock:
            cursor = self.conn.cursor()
            # Ejecutar cada sentencia del esquema por separado
            for statement in self.SCHEMA.strip().split(";"):
                statement = statement.strip()
                if statement:
                    cursor.execute(statement)
            self.conn.commit()

    # ------------------------------------------------------------------ #
    #  Módulo 1: Violations                                                #
    # ------------------------------------------------------------------ #

    def insert_violation(self, src_ip: str, src_mac: str, dst_ip: str,
                         protocol: str, reason: str, raw_info: dict = None) -> int:
        """
        Registra una violación de whitelist.

        Args:
            src_ip:    IP origen del paquete no autorizado
            src_mac:   MAC origen del paquete no autorizado
            dst_ip:    IP destino
            protocol:  Protocolo detectado (ARP, IP, TCP, UDP)
            reason:    'IP_NOT_AUTHORIZED' | 'MAC_NOT_AUTHORIZED'
            raw_info:  Dict con información adicional del paquete (opcional)

        Returns:
            ID del registro insertado
        """
        sql = """
            INSERT INTO violations
                (timestamp, src_ip, src_mac, dst_ip, protocol, reason, alerted, raw_info)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
        """
        raw_json = json.dumps(raw_info) if raw_info else None
        with self._lock:
            cur = self.conn.execute(sql, (
                datetime.now().isoformat(),
                src_ip, src_mac, dst_ip, protocol, reason, raw_json
            ))
            self.conn.commit()
            return cur.lastrowid

    def mark_violation_alerted(self, violation_id: int):
        """Marca una violación como ya notificada por correo."""
        with self._lock:
            self.conn.execute(
                "UPDATE violations SET alerted = 1 WHERE id = ?",
                (violation_id,)
            )
            self.conn.commit()

    def get_recent_violations(self, limit: int = 50) -> list:
        """Retorna las N violaciones más recientes."""
        cur = self.conn.execute(
            "SELECT * FROM violations ORDER BY timestamp DESC LIMIT ?",
            (limit,)
        )
        return [dict(row) for row in cur.fetchall()]

    def count_violations_by_ip(self, ip: str) -> int:
        """Cuenta cuántas veces una IP ha violado la whitelist."""
        cur = self.conn.execute(
            "SELECT COUNT(*) FROM violations WHERE src_ip = ?", (ip,)
        )
        return cur.fetchone()[0]

    # ------------------------------------------------------------------ #
    #  Módulo 2: DNS Queries                                               #
    # ------------------------------------------------------------------ #

    def insert_dns_query(self, src_ip: str, domain: str,
                         query_type: str = "A", response_ip: str = None) -> int:
        """
        Registra una consulta DNS capturada.

        Args:
            src_ip:      IP del cliente que hizo la consulta
            domain:      Nombre de dominio consultado
            query_type:  Tipo de registro DNS (A, AAAA, MX, CNAME...)
            response_ip: IP resuelta (si está disponible)

        Returns:
            ID del registro insertado
        """
        sql = """
            INSERT INTO dns_queries (timestamp, src_ip, domain, query_type, response_ip)
            VALUES (?, ?, ?, ?, ?)
        """
        with self._lock:
            cur = self.conn.execute(sql, (
                datetime.now().isoformat(),
                src_ip, domain, query_type, response_ip
            ))
            self.conn.commit()
            return cur.lastrowid

    def get_top_domains(self, limit: int = 10) -> list:
        """
        Retorna los dominios más consultados.

        Returns:
            Lista de dicts: [{"domain": "...", "count": N}, ...]
        """
        sql = """
            SELECT domain, COUNT(*) as count
            FROM dns_queries
            GROUP BY domain
            ORDER BY count DESC
            LIMIT ?
        """
        cur = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cur.fetchall()]

    def get_dns_history(self, src_ip: str = None, limit: int = 100) -> list:
        """
        Retorna historial de consultas DNS, opcionalmente filtrado por IP.
        """
        if src_ip:
            sql = "SELECT * FROM dns_queries WHERE src_ip = ? ORDER BY timestamp DESC LIMIT ?"
            cur = self.conn.execute(sql, (src_ip, limit))
        else:
            sql = "SELECT * FROM dns_queries ORDER BY timestamp DESC LIMIT ?"
            cur = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cur.fetchall()]

    def get_all_dns_for_export(self) -> list:
        """Retorna todos los registros DNS para exportar a CSV."""
        cur = self.conn.execute("SELECT * FROM dns_queries ORDER BY timestamp ASC")
        return [dict(row) for row in cur.fetchall()]

    # ------------------------------------------------------------------ #
    #  Módulo 3: HTTP Requests                                             #
    # ------------------------------------------------------------------ #

    def insert_http_request(self, src_ip: str, dst_ip: str,
                            host: str, method: str = "GET",
                            path: str = "/", dst_port: int = 80) -> int:
        """
        Registra una petición HTTP capturada.
        """
        sql = """
            INSERT INTO http_requests
                (timestamp, src_ip, dst_ip, dst_port, host, method, path)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """
        with self._lock:
            cur = self.conn.execute(sql, (
                datetime.now().isoformat(),
                src_ip, dst_ip, dst_port, host, method, path
            ))
            self.conn.commit()
            return cur.lastrowid

    def get_recent_http(self, limit: int = 50) -> list:
        """Retorna las peticiones HTTP más recientes."""
        cur = self.conn.execute(
            "SELECT * FROM http_requests ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        return [dict(row) for row in cur.fetchall()]

    # ------------------------------------------------------------------ #
    #  Módulo 4: Threat Events                                             #
    # ------------------------------------------------------------------ #

    def insert_threat_event(self, ip: str, abuse_score: int,
                            country_code: str, isp: str,
                            categories: list, usage_type: str = None,
                            domain: str = None, source: str = "abuseipdb",
                            is_critical: bool = False) -> int:
        """
        Registra un evento de Threat Intelligence.

        Args:
            ip:           IP analizada
            abuse_score:  Puntaje AbuseIPDB (0-100)
            country_code: Código de país ISO (ej: "MX", "US")
            isp:          Proveedor de internet
            categories:   Lista de categorías de abuso
            usage_type:   Tipo de uso de la IP (Commercial, ISP, etc.)
            domain:       Dominio asociado a la IP
            source:       Fuente de la inteligencia ('abuseipdb', 'virustotal')
            is_critical:  True si supera el umbral configurado
        """
        sql = """
            INSERT INTO threat_events
                (timestamp, ip, abuse_score, country_code, isp, domain,
                 categories, usage_type, source, is_critical)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        with self._lock:
            cur = self.conn.execute(sql, (
                datetime.now().isoformat(),
                ip, abuse_score, country_code, isp, domain,
                json.dumps(categories), usage_type, source,
                1 if is_critical else 0
            ))
            self.conn.commit()
            return cur.lastrowid

    def get_threat_events(self, critical_only: bool = False, limit: int = 50) -> list:
        """
        Retorna eventos de amenaza, opcionalmente solo los críticos.
        """
        if critical_only:
            sql = """SELECT * FROM threat_events WHERE is_critical = 1
                     ORDER BY timestamp DESC LIMIT ?"""
        else:
            sql = "SELECT * FROM threat_events ORDER BY timestamp DESC LIMIT ?"
        cur = self.conn.execute(sql, (limit,))
        return [dict(row) for row in cur.fetchall()]

    def ip_was_recently_checked(self, ip: str, within_seconds: int = 300) -> bool:
        """
        Verifica si una IP ya fue consultada en Threat Intel recientemente.
        Usado para implementar el caché a nivel de base de datos.
        """
        sql = """
            SELECT COUNT(*) FROM threat_events
            WHERE ip = ?
            AND datetime(timestamp) >= datetime('now', ?)
        """
        interval = f"-{within_seconds} seconds"
        cur = self.conn.execute(sql, (ip, interval))
        return cur.fetchone()[0] > 0

    # ------------------------------------------------------------------ #
    #  Módulo 5: Forensic Reports                                          #
    # ------------------------------------------------------------------ #

    def insert_forensic_report(self, ip: str, org: str, asn: str,
                               asn_description: str, country: str,
                               abuse_email: str, whois_raw: str,
                               rdap_raw: dict) -> int:
        """
        Guarda un reporte forense completo de una IP.
        """
        sql = """
            INSERT INTO forensic_reports
                (timestamp, ip, org, asn, asn_description, country,
                 abuse_email, whois_raw, rdap_raw)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        with self._lock:
            cur = self.conn.execute(sql, (
                datetime.now().isoformat(),
                ip, org, asn, asn_description, country,
                abuse_email, whois_raw, json.dumps(rdap_raw)
            ))
            self.conn.commit()
            return cur.lastrowid

    def get_forensic_report(self, ip: str) -> dict | None:
        """
        Retorna el reporte forense más reciente de una IP.
        """
        cur = self.conn.execute(
            "SELECT * FROM forensic_reports WHERE ip = ? ORDER BY timestamp DESC LIMIT 1",
            (ip,)
        )
        row = cur.fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------ #
    #  Estadísticas generales                                              #
    # ------------------------------------------------------------------ #

    def get_summary_stats(self) -> dict:
        """
        Retorna estadísticas generales del IDS para mostrar al finalizar.
        """
        stats = {}
        tables = {
            "violations":       "SELECT COUNT(*) FROM violations",
            "dns_queries":      "SELECT COUNT(*) FROM dns_queries",
            "http_requests":    "SELECT COUNT(*) FROM http_requests",
            "threat_events":    "SELECT COUNT(*) FROM threat_events",
            "critical_threats": "SELECT COUNT(*) FROM threat_events WHERE is_critical = 1",
            "forensic_reports": "SELECT COUNT(*) FROM forensic_reports",
        }
        for key, sql in tables.items():
            stats[key] = self.conn.execute(sql).fetchone()[0]
        return stats

    # ------------------------------------------------------------------ #
    #  Cierre de conexión                                                  #
    # ------------------------------------------------------------------ #

    def close(self):
        """Cierra la conexión a la base de datos de forma limpia."""
        if hasattr(self._local, "conn") and self._local.conn:
            self._local.conn.close()
            self._local.conn = None
