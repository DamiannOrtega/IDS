"""
packet_sniffer.py — Motor de Captura de Paquetes
=================================================
NetSentinel IDS

Responsabilidades:
  - Capturar paquetes de red en tiempo real usando Scapy
  - Parsear protocolos: ARP, IP, TCP, UDP, DNS, HTTP (puerto 80)
  - Extraer campos relevantes (src_ip, dst_ip, src_mac, dominio...)
  - Distribuir cada paquete a los módulos de análisis correspondientes
  - Llevar estadísticas en tiempo real del tráfico capturado

Requiere privilegios root para acceso a la interfaz de red:
  sudo python3 src/main.py

Flujo por paquete:
  Paquete capturado
    ├── Whitelist check (IP + MAC)
    ├── DNS monitor    (si es consulta DNS)
    ├── HTTP monitor   (si es paquete TCP puerto 80)
    └── Threat Intel   (si es IP pública nueva)

Uso:
  from packet_sniffer import PacketSniffer
  sniffer = PacketSniffer(interface="eth0", ...)
  sniffer.start()
"""

import os
import time
import threading
from datetime import datetime

# Scapy - captura y análisis de paquetes
# dns_monitor se importa dinámicamente via inyección de dependencias (ver __init__)
from scapy.all import sniff, ARP, IP, TCP, UDP, DNS, DNSQR, Ether, Raw
from scapy.layers.http import HTTP, HTTPRequest   # Capa HTTP de Scapy

from utils import (
    setup_logger,
    is_private_ip,
    is_broadcast_ip,
    is_broadcast_mac,
    is_multicast_ip,
    is_multicast_mac,
    normalize_mac,
    is_valid_ip,
    sanitize_for_log,
    get_timestamp,
)

logger = setup_logger("packet_sniffer")


class PacketSniffer:
    """
    Motor principal de captura de paquetes de red.

    Usa scapy.sniff() en modo callback: por cada paquete capturado
    se invoca _process_packet() que lo distribuye a los módulos
    de análisis.

    Los módulos de análisis se inyectan como dependencias para
    mantener el sniffer desacoplado del resto del sistema.
    """

    def __init__(self, interface: str = "eth0"):
        """
        Inicializa el sniffer.

        Args:
            interface: Nombre de la interfaz de red a monitorear
                       (ej: 'eth0', 'wlan0', 'enp3s0')
        """
        self.interface = interface
        self._running = False
        self._stop_event = threading.Event()
        self._sniffer_thread: threading.Thread | None = None

        # Estadísticas en tiempo real
        self._stats = {
            "packets_total":    0,
            "packets_arp":      0,
            "packets_ip":       0,
            "packets_tcp":      0,
            "packets_udp":      0,
            "packets_dns":      0,
            "packets_http":     0,
            "violations":       0,
            "threats":          0,
            "start_time":       None,
        }
        self._stats_lock = threading.Lock()

        # --- Módulos de análisis (inyectados externamente desde main.py) ---
        self.whitelist_checker = None   # WhitelistChecker  (Fase 3)
        self.dns_monitor       = None   # DNSMonitor        (Fase 4) ← ACTIVO
        self.threat_intel      = None   # ThreatIntelEngine (Fase 5)
        self.db                = None   # Database          (Fase 2)

        # Conjunto de IPs en análisis (evita procesar la misma IP
        # en Threat Intel mientras ya hay un hilo trabajando en ella)
        self._ips_being_analyzed: set = set()
        self._ips_lock = threading.Lock()

        # Umbral de puntaje de amenaza desde variable de entorno
        self._threat_threshold = int(
            os.environ.get("ABUSE_SCORE_THRESHOLD", "50")
        )

    # ------------------------------------------------------------------ #
    #  Control del sniffer                                                 #
    # ------------------------------------------------------------------ #

    def start(self):
        """
        Inicia la captura de paquetes en el hilo principal (bloqueante).
        Llama a esto desde main.py dentro de un try/except KeyboardInterrupt.
        """
        if self._running:
            logger.warning("El sniffer ya está en ejecución.")
            return

        self._running = True
        self._stop_event.clear()
        self._stats["start_time"] = datetime.now()

        logger.info(
            f"🎯 Iniciando captura en interfaz: [bold cyan]{self.interface}[/bold cyan]"
        )
        logger.info(
            "Presiona [bold]CTRL+C[/bold] para detener el IDS y generar reporte final."
        )

        try:
            # store=False: no guardar paquetes en memoria (ahorra RAM)
            # prn=callback: función llamada por cada paquete
            # stop_filter: función que retorna True para detener el sniff
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda p: self._stop_event.is_set(),
            )
        except PermissionError:
            logger.error(
                "[red]ERROR: Permisos insuficientes.[/red] "
                "Ejecuta el IDS con: [bold]sudo python3 src/main.py[/bold]"
            )
        except OSError as e:
            logger.error(
                f"[red]ERROR de interfaz:[/red] {e}. "
                f"Verifica que '{self.interface}' existe con: [bold]ip link show[/bold]"
            )
        finally:
            self._running = False

    def start_background(self):
        """
        Inicia el sniffer en un hilo de fondo (no bloqueante).
        Útil para pruebas o cuando main.py necesita hacer otras cosas.
        """
        self._sniffer_thread = threading.Thread(
            target=self.start,
            name="PacketSnifferThread",
            daemon=True
        )
        self._sniffer_thread.start()

    def stop(self):
        """
        Detiene el sniffer de forma limpia.
        Envía la señal de parada y espera a que el hilo termine.
        """
        logger.info("Señal de parada recibida. Finalizando captura...")
        self._stop_event.set()
        self._running = False

        if self._sniffer_thread and self._sniffer_thread.is_alive():
            self._sniffer_thread.join(timeout=5)

    @property
    def is_running(self) -> bool:
        return self._running

    # ------------------------------------------------------------------ #
    #  Callback principal — procesamiento de paquetes                      #
    # ------------------------------------------------------------------ #

    def _process_packet(self, pkt):
        """
        Callback invocado por Scapy por cada paquete capturado.
        Identifica el tipo de paquete y lo enruta al análisis correspondiente.

        Args:
            pkt: Objeto Scapy Packet
        """
        with self._stats_lock:
            self._stats["packets_total"] += 1

        try:
            # ── Capa ARP ──────────────────────────────────────────────
            if pkt.haslayer(ARP):
                self._handle_arp(pkt)

            # ── Capa IP (IPv4) ────────────────────────────────────────
            elif pkt.haslayer(IP):
                self._handle_ip(pkt)

        except Exception as e:
            # Capturar excepciones en el callback para que el sniffer
            # no se caiga por un paquete malformado
            logger.debug(f"Error procesando paquete: {e}")

    # ------------------------------------------------------------------ #
    #  Handlers por protocolo                                              #
    # ------------------------------------------------------------------ #

    def _handle_arp(self, pkt):
        """
        Procesa paquetes ARP (Address Resolution Protocol).

        ARP opera en Capa 2 y permite obtener la dirección MAC real
        del dispositivo que está generando tráfico. Es el único protocolo
        que expone ambas: IP y MAC simultáneamente.

        Campos extraídos:
          - psrc:  IP origen
          - hwsrc: MAC origen
          - pdst:  IP destino
        """
        with self._stats_lock:
            self._stats["packets_arp"] += 1

        try:
            src_ip  = pkt[ARP].psrc    # IP del dispositivo
            src_mac = pkt[ARP].hwsrc   # MAC del dispositivo
            dst_ip  = pkt[ARP].pdst    # IP que se está consultando

            # Ignorar MACs inválidas o de broadcast
            if not src_mac or is_broadcast_mac(normalize_mac(src_mac)):
                return

            # Información para logs y DB
            raw_info = {
                "type":    "ARP",
                "op":      pkt[ARP].op,  # 1=who-has, 2=is-at
                "src_ip":  src_ip,
                "src_mac": src_mac,
                "dst_ip":  dst_ip,
            }

            # Verificar contra whitelist (Capa 2 + Capa 3)
            is_authorized = True
            if self.whitelist_checker:
                is_authorized = self.whitelist_checker.check_packet(
                    src_ip=src_ip,
                    src_mac=normalize_mac(src_mac),
                    dst_ip=dst_ip,
                    protocol="ARP",
                    raw_info=raw_info
                )
                if not is_authorized:
                    with self._stats_lock:
                        self._stats["violations"] += 1

        except Exception as e:
            logger.debug(f"Error en handler ARP: {e}")

    def _handle_ip(self, pkt):
        """
        Procesa paquetes con capa IP (IPv4).
        Delega a handlers específicos según el protocolo de transporte.

        Campos base extraídos:
          - IP.src:  IP origen
          - IP.dst:  IP destino
          - Ether.src: MAC origen (si hay capa Ethernet)
        """
        with self._stats_lock:
            self._stats["packets_ip"] += 1

        try:
            src_ip  = pkt[IP].src
            dst_ip  = pkt[IP].dst
            src_mac = pkt[Ether].src if pkt.haslayer(Ether) else None

            # Ignorar tráfico broadcast/multicast a nivel IP
            if is_broadcast_ip(src_ip) or is_multicast_ip(src_ip):
                return

            # Ignorar el propio loopback
            if src_ip == "127.0.0.1":
                return

            # Protocolo de transporte
            proto = self._get_protocol(pkt)

            # Verificar contra whitelist (solo IP en capa 3)
            if self.whitelist_checker:
                is_auth = self.whitelist_checker.check_packet(
                    src_ip=src_ip,
                    src_mac=normalize_mac(src_mac) if src_mac else None,
                    dst_ip=dst_ip,
                    protocol=proto,
                )
                if not is_auth:
                    with self._stats_lock:
                        self._stats["violations"] += 1

            # ── DNS ──────────────────────────────────────────────────
            if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                self._handle_dns(pkt, src_ip)
                with self._stats_lock:
                    self._stats["packets_dns"] += 1

            # ── TCP ──────────────────────────────────────────────────
            if pkt.haslayer(TCP):
                with self._stats_lock:
                    self._stats["packets_tcp"] += 1

                # HTTP (puerto 80 destino)
                if pkt[TCP].dport == 80 and pkt.haslayer(Raw):
                    self._handle_http(pkt, src_ip, dst_ip)
                    with self._stats_lock:
                        self._stats["packets_http"] += 1

            # ── UDP ──────────────────────────────────────────────────
            elif pkt.haslayer(UDP):
                with self._stats_lock:
                    self._stats["packets_udp"] += 1

            # ── Threat Intelligence (solo IPs públicas) ───────────────
            # Solo verificar dst_ip: es la IP del servidor al que se conectan
            if dst_ip and not is_private_ip(dst_ip):
                self._check_threat_intel(dst_ip)

        except Exception as e:
            logger.debug(f"Error en handler IP: {e}")

    def _handle_dns(self, pkt, src_ip: str):
        """
        Extrae el dominio de una consulta DNS.

        Las consultas DNS tienen una capa DNSQR (DNS Question Record)
        con el campo qname que contiene el dominio consultado.

        Args:
            pkt:    Paquete Scapy con capa DNS
            src_ip: IP del cliente que hizo la consulta
        """
        try:
            # Iterar sobre todas las preguntas del paquete DNS
            dns_layer = pkt[DNS]
            if dns_layer.qdcount == 0:  # Sin preguntas
                return

            for i in range(dns_layer.qdcount):
                try:
                    question = dns_layer.qd
                    if question is None:
                        continue

                    # qname viene con un punto al final: "example.com."
                    domain = question.qname.decode("utf-8", errors="replace")
                    domain = domain.rstrip(".")

                    # Ignorar dominios locales/vacíos
                    if not domain or domain in ("localhost", "local"):
                        continue

                    # Tipo de consulta (1=A, 28=AAAA, 15=MX, etc.)
                    query_type_num = question.qtype
                    query_type = self._dns_qtype_name(query_type_num)

                    logger.debug(f"DNS | {src_ip} → {domain} ({query_type})")

                    # Guardar en base de datos
                    if self.db:
                        self.db.insert_dns_query(
                            src_ip=src_ip,
                            domain=sanitize_for_log(domain),
                            query_type=query_type,
                        )

                    # Delegar al monitor de DNS
                    if self.dns_monitor:
                        self.dns_monitor.on_dns_query(
                            src_ip=src_ip,
                            domain=domain,
                            query_type=query_type
                        )

                    # Mover al siguiente QD si hay más de uno
                    if question.payload:
                        question = question.payload

                except Exception:
                    break

        except Exception as e:
            logger.debug(f"Error en handler DNS: {e}")

    def _handle_http(self, pkt, src_ip: str, dst_ip: str):
        """
        Extrae información de peticiones HTTP (puerto 80).

        Analiza el payload Raw de TCP buscando el encabezado HTTP.
        Solo captura metadata (Host, Method, Path), NO el cuerpo.

        Args:
            pkt:    Paquete Scapy con capa TCP/Raw
            src_ip: IP del cliente
            dst_ip: IP del servidor web
        """
        try:
            raw_data = bytes(pkt[Raw].load)

            # Decodificar payload con manejo de errores
            try:
                payload = raw_data.decode("utf-8", errors="replace")
            except Exception:
                return

            # Verificar que es una petición HTTP
            first_line = payload.split("\r\n")[0]
            http_methods = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ",
                            "OPTIONS ", "PATCH ", "CONNECT ")

            if not any(first_line.startswith(m) for m in http_methods):
                return

            # Parsear método y path
            parts = first_line.split(" ")
            method = parts[0] if len(parts) > 0 else "GET"
            path   = parts[1] if len(parts) > 1 else "/"

            # Extraer header Host
            host = ""
            for line in payload.split("\r\n"):
                if line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip()
                    break

            if not host:
                host = dst_ip

            logger.debug(
                f"HTTP | {src_ip} → {host}{path[:50]} [{method}]"
            )

            # Guardar en base de datos
            if self.db:
                self.db.insert_http_request(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    host=sanitize_for_log(host),
                    method=method,
                    path=sanitize_for_log(path[:200]),
                    dst_port=80
                )

            # Notificar al DNS monitor (para estadísticas unificadas)
            if self.dns_monitor:
                self.dns_monitor.on_http_request(
                    src_ip=src_ip,
                    host=host,
                    method=method
                )

        except Exception as e:
            logger.debug(f"Error en handler HTTP: {e}")

    # ------------------------------------------------------------------ #
    #  Threat Intelligence (en hilo separado)                              #
    # ------------------------------------------------------------------ #

    def _check_threat_intel(self, ip: str):
        """
        Inicia el análisis de Threat Intelligence para una IP pública.
        Se ejecuta en un hilo separado para no bloquear la captura.

        Aplica deduplicación: si la IP ya está siendo analizada,
        no se lanza un nuevo hilo.

        Args:
            ip: Dirección IP pública a analizar
        """
        if not self.threat_intel:
            return

        # Deduplicación: evitar múltiples hilos para la misma IP
        with self._ips_lock:
            if ip in self._ips_being_analyzed:
                return
            self._ips_being_analyzed.add(ip)

        thread = threading.Thread(
            target=self._run_threat_check,
            args=(ip,),
            daemon=True,
            name=f"ThreatIntel-{ip}"
        )
        thread.start()

    def _run_threat_check(self, ip: str):
        """
        Ejecuta el análisis de Threat Intelligence en background.
        Llama a ThreatIntelEngine.check_ip() y actualiza estadísticas.
        Libera la IP del conjunto de análisis al terminar.

        Args:
            ip: IP a analizar
        """
        try:
            result = self.threat_intel.check_ip(ip)
            # ThreatIntelResult tiene atributo is_critical (no es dict)
            if result and result.is_critical:
                with self._stats_lock:
                    self._stats["threats"] += 1
        except Exception as e:
            logger.debug(f"Error en análisis Threat Intel para {ip}: {e}")
        finally:
            with self._ips_lock:
                self._ips_being_analyzed.discard(ip)

    # ------------------------------------------------------------------ #
    #  Helpers                                                             #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _get_protocol(pkt) -> str:
        """Determina el nombre del protocolo de transporte del paquete."""
        if pkt.haslayer(TCP):
            if pkt[TCP].dport == 80 or pkt[TCP].sport == 80:
                return "HTTP"
            if pkt[TCP].dport == 443 or pkt[TCP].sport == 443:
                return "HTTPS"
            return "TCP"
        if pkt.haslayer(UDP):
            if pkt[UDP].dport == 53 or pkt[UDP].sport == 53:
                return "DNS"
            return "UDP"
        return "IP"

    @staticmethod
    def _dns_qtype_name(qtype: int) -> str:
        """Convierte el número de tipo de query DNS a nombre legible."""
        QTYPES = {
            1:   "A",
            2:   "NS",
            5:   "CNAME",
            6:   "SOA",
            12:  "PTR",
            15:  "MX",
            16:  "TXT",
            28:  "AAAA",
            33:  "SRV",
            255: "ANY",
        }
        return QTYPES.get(qtype, f"TYPE{qtype}")

    # ------------------------------------------------------------------ #
    #  Estadísticas                                                        #
    # ------------------------------------------------------------------ #

    def get_stats(self) -> dict:
        """
        Retorna las estadísticas actuales de captura.

        Returns:
            Dict con contadores por tipo de paquete + uptime
        """
        with self._stats_lock:
            stats = self._stats.copy()

        if stats["start_time"]:
            uptime = datetime.now() - stats["start_time"]
            stats["uptime_seconds"] = int(uptime.total_seconds())
            stats["uptime_str"] = str(uptime).split(".")[0]
        else:
            stats["uptime_seconds"] = 0
            stats["uptime_str"] = "00:00:00"

        # Calcular paquetes por segundo
        if stats["uptime_seconds"] > 0:
            stats["packets_per_second"] = round(
                stats["packets_total"] / stats["uptime_seconds"], 2
            )
        else:
            stats["packets_per_second"] = 0.0

        return stats

    def reset_stats(self):
        """Reinicia todos los contadores de estadísticas."""
        with self._stats_lock:
            for key in self._stats:
                if key != "start_time":
                    self._stats[key] = 0
            self._stats["start_time"] = datetime.now()

    def __repr__(self) -> str:
        stats = self.get_stats()
        return (
            f"<PacketSniffer iface={self.interface} "
            f"running={self._running} "
            f"packets={stats['packets_total']}>"
        )
