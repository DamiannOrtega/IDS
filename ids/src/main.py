"""
main.py — Punto de Entrada Principal de NetSentinel IDS
========================================================
NetSentinel IDS v1.0

Orquestador del sistema. Responsabilidades:
  1. Parsear argumentos de línea de comandos
  2. Cargar .env y configuraciones
  3. Inicializar todos los módulos en orden correcto
  4. Inyectar dependencias entre módulos
  5. Mostrar banner y dashboard Rich en consola
  6. Iniciar la captura de paquetes (bloqueante)
  7. Manejar CTRL+C para salida limpia
  8. Generar reporte final y mostrar estadísticas

Ejecución:
  sudo python3 src/main.py
  sudo python3 src/main.py --interface wlan0
  sudo python3 src/main.py --interface eth0 --test-email
  sudo python3 src/main.py --show-whitelist
  sudo python3 src/main.py --export-csv

Nota: Debe ejecutarse con sudo para poder capturar paquetes de red.
"""

import sys
import os
import argparse
import signal
import time
from pathlib import Path
from datetime import datetime

# ── Ajustar el path para importar desde src/ ──────────────────────────
# Necesario cuando se ejecuta como: sudo python3 src/main.py
_SRC_DIR = Path(__file__).parent
_IDS_DIR = _SRC_DIR.parent
sys.path.insert(0, str(_SRC_DIR))
sys.path.insert(0, str(_IDS_DIR))

# Cambiar el directorio de trabajo al directorio raíz del proyecto
# para que las rutas relativas (config/, logs/, reports/) funcionen
os.chdir(str(_IDS_DIR))

# ── Imports del proyecto ──────────────────────────────────────────────
from utils import (
    load_env,
    get_env,
    setup_logger,
    get_timestamp,
    get_timestamp_for_filename,
    generate_csv,
    console,
)
from database       import Database
from whitelist      import WhitelistChecker
from alerts         import AlertEngine
from packet_sniffer import PacketSniffer
from dns_monitor    import DNSMonitor          # ← FASE 4
from threat_intel   import ThreatIntelEngine  # ← FASE 5
from forensic       import ForensicEngine     # ← FASE 6: Activo

# Rich para el dashboard
from rich.table   import Table
from rich.panel   import Panel
from rich.columns import Columns
from rich.text    import Text
from rich         import box
from rich.align   import Align
from rich.rule    import Rule

# ── Logger principal ──────────────────────────────────────────────────
logger = setup_logger("main")


# ====================================================================== #
#  BANNER Y DASHBOARD                                                     #
# ====================================================================== #

BANNER = r"""
 _   _      _   _____            _   _          _   _____ _____  _____ 
| \ | |    | | /  ___|          | | (_)        | | |_   _|  __ \/ ____|
|  \| | ___| |_\ `--.  ___ _ __ | |_ _ _ __   ___| |  | | |  | | (___  
| . ` |/ _ \ __|`--. \/ _ \ '_ \| __| | '_ \ / _ \ |  | | |  | |\___ \ 
| |\  |  __/ |_/\__/ /  __/ | | | |_| | | | |  __/ |__| | |__| |____) |
|_| \_|\___|\__\____/ \___|_| |_|\__|_|_| |_|\___\_____|_____/|_____/ 
"""

def show_banner():
    """Muestra el banner de inicio del IDS con información de versión."""
    console.print(
        Panel(
            Align.center(
                Text(BANNER, style="bold cyan") +
                Text("\n  Sistema Inteligente de Detección de Intrusiones v1.0",
                     style="bold white") +
                Text("\n  Proyecto Académico | Python 3 + Scapy | Kali Linux",
                     style="dim white")
            ),
            style="cyan",
            border_style="bright_cyan",
        )
    )
    console.print()


def show_config_table(interface: str, whitelist: WhitelistChecker,
                       alert_engine: AlertEngine, db: Database,
                       dns_monitor=None, threat_intel=None, forensic_engine=None):
    """
    Muestra una tabla de configuración inicial del IDS.
    Ayuda al usuario a verificar que todo está correctamente configurado
    antes de iniciar la captura.
    """
    wl_status = whitelist.get_status()
    al_status = alert_engine.get_status()

    # ── Tabla de configuración ──
    table = Table(
        title="⚙  Configuración del Sistema",
        box=box.ROUNDED,
        border_style="cyan",
        title_style="bold cyan",
        show_lines=True,
    )
    table.add_column("Parámetro",     style="bold white",   no_wrap=True)
    table.add_column("Valor",         style="cyan")
    table.add_column("Estado",        style="bold",          justify="center")

    # Interfaz
    table.add_row(
        "Interfaz de red",
        interface,
        "[green]✓[/green]"
    )

    # Whitelist
    table.add_row(
        "IPs autorizadas",
        str(wl_status["authorized_ips_count"]),
        "[green]✓[/green]" if wl_status["authorized_ips_count"] > 0 else "[yellow]⚠[/yellow]"
    )
    table.add_row(
        "MACs autorizadas",
        str(wl_status["authorized_macs_count"]),
        "[green]✓[/green]" if wl_status["authorized_macs_count"] > 0 else "[yellow]⚠[/yellow]"
    )
    table.add_row(
        "Redes CIDR",
        str(wl_status["authorized_networks_count"]),
        "[green]✓[/green]" if wl_status["authorized_networks_count"] > 0 else "[dim]—[/dim]"
    )

    # Alertas
    email_status = "[green]✓ Habilitado[/green]" if al_status["email_enabled"] else "[red]✗ Desactivado[/red]"
    table.add_row("Alertas por correo", al_status["sender"] or "No configurado", email_status)
    table.add_row("Destinatario", al_status["recipient"] or "No configurado", "")
    table.add_row(
        "Cooldown alertas",
        f"{wl_status['cooldown_seconds']}s",
        "[green]✓[/green]"
    )

    # DB
    stats = db.get_summary_stats()
    table.add_row(
        "Base de datos",
        "ids.db",
        "[green]✓[/green]"
    )

    # DNS Monitor
    if dns_monitor:
        table.add_row(
            "DNS Monitor",
            f"Blacklist: {len(dns_monitor._blacklist_domains)} dominios",
            "[green]✓ Activo[/green]"
        )
    else:
        table.add_row("DNS Monitor", "Desactivado", "[dim]—[/dim]")

    # Threat Intelligence
    if threat_intel:
        ti_stats = threat_intel.get_stats()
        ti_enabled = ti_stats.get("enabled", False)
        ti_val = (
            f"Umbral: {ti_stats['threshold']}/100 | Cache TTL: {ti_stats['cache_ttl']}s"
            if ti_enabled else "API key no configurada"
        )
        table.add_row(
            "Threat Intel (AbuseIPDB)",
            ti_val,
            "[green]✓ Activo[/green]" if ti_enabled else "[yellow]⚠ Sin API key[/yellow]"
        )
    else:
        table.add_row("Threat Intel", "Desactivado", "[dim]—[/dim]")

    # Forensic Engine
    if forensic_engine:
        table.add_row(
            "Forense (WHOIS+RDAP)",
            f"RIR endpoints: {len(forensic_engine.RDAP_ENDPOINTS)}",
            "[green]✓ Activo[/green]"
        )
    else:
        table.add_row("Forense", "Desactivado", "[dim]—[/dim]")

    console.print(table)
    console.print()


def show_stats_table(sniffer: PacketSniffer, db: Database):
    """
    Muestra las estadísticas finales de la sesión al salir.
    """
    stats = sniffer.get_stats()
    db_stats = db.get_summary_stats()

    console.print()
    console.print(Rule("[bold cyan]📊 Estadísticas de la Sesión[/bold cyan]", style="cyan"))
    console.print()

    # ── Tabla de tráfico capturado ──
    traffic_table = Table(
        title="Tráfico Capturado",
        box=box.SIMPLE_HEAVY,
        border_style="blue",
        title_style="bold blue"
    )
    traffic_table.add_column("Tipo",     style="white",      no_wrap=True)
    traffic_table.add_column("Paquetes", style="bold cyan",  justify="right")

    traffic_table.add_row("Total",  str(stats["packets_total"]))
    traffic_table.add_row("ARP",    str(stats["packets_arp"]))
    traffic_table.add_row("IP",     str(stats["packets_ip"]))
    traffic_table.add_row("TCP",    str(stats["packets_tcp"]))
    traffic_table.add_row("UDP",    str(stats["packets_udp"]))
    traffic_table.add_row("DNS",    str(stats["packets_dns"]))
    traffic_table.add_row("HTTP",   str(stats["packets_http"]))

    # ── Tabla de eventos del IDS ──
    events_table = Table(
        title="Eventos Detectados",
        box=box.SIMPLE_HEAVY,
        border_style="red",
        title_style="bold red"
    )
    events_table.add_column("Tipo",     style="white",      no_wrap=True)
    events_table.add_column("Total",    style="bold red",   justify="right")

    events_table.add_row("Violaciones whitelist",   str(db_stats["violations"]))
    events_table.add_row("Consultas DNS",           str(db_stats["dns_queries"]))
    events_table.add_row("Peticiones HTTP",         str(db_stats["http_requests"]))
    events_table.add_row("Amenazas detectadas",     str(db_stats["threat_events"]))
    events_table.add_row("Amenazas críticas",       str(db_stats["critical_threats"]))
    events_table.add_row("Reportes forenses",       str(db_stats["forensic_reports"]))

    # ── Info de sesión ──
    session_table = Table(
        title="Información de Sesión",
        box=box.SIMPLE_HEAVY,
        border_style="green",
        title_style="bold green"
    )
    session_table.add_column("Campo",   style="white",      no_wrap=True)
    session_table.add_column("Valor",   style="bold green")

    session_table.add_row("Duración",       stats.get("uptime_str", "N/A"))
    session_table.add_row("Pkt/segundo",    str(stats.get("packets_per_second", 0)))
    session_table.add_row("Interfaz",       sniffer.interface)
    session_table.add_row("Timestamp fin",  datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    console.print(Columns([traffic_table, events_table, session_table]))


def show_top_domains(db: Database, dns_monitor=None, top_n: int = 10):
    """
    Muestra los dominios más visitados al finalizar la sesión.
    Prioriza los datos en memoria del dns_monitor (más completos),
    luego los de la DB como fallback.
    """
    # Intentar usar el monitor en memoria primero
    if dns_monitor:
        dns_monitor.print_top_domains_table(n=top_n)
        return

    # Fallback: leer desde DB
    domains = db.get_top_domains(limit=top_n)
    if not domains:
        return

    console.print()
    table = Table(
        title=f"🌐 Top {top_n} Dominios Más Visitados",
        box=box.ROUNDED,
        border_style="magenta",
        title_style="bold magenta",
        show_lines=True,
    )
    table.add_column("Rank",    style="dim white",   justify="center", width=6)
    table.add_column("Dominio", style="bold white",  no_wrap=True)
    table.add_column("Consultas", style="bold cyan", justify="right",  width=12)

    for idx, row in enumerate(domains, 1):
        rank_style = "bold yellow" if idx == 1 else ("bold cyan" if idx <= 3 else "white")
        table.add_row(f"#{idx}", row["domain"], str(row["count"]))

    console.print(table)


# ====================================================================== #
#  ARGUMENTOS CLI                                                         #
# ====================================================================== #

def build_arg_parser() -> argparse.ArgumentParser:
    """
    Define y retorna el parser de argumentos de línea de comandos.
    """
    parser = argparse.ArgumentParser(
        prog="NetSentinel IDS",
        description=(
            "NetSentinel IDS — Sistema Inteligente de Detección de Intrusiones\n"
            "Ejecutar con sudo: sudo python3 src/main.py"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  sudo python3 src/main.py                          # Usar interfaz por defecto (.env)
  sudo python3 src/main.py --interface wlan0        # Monitorear WiFi
  sudo python3 src/main.py --interface eth0 --verbose
  sudo python3 src/main.py --test-email             # Probar configuración SMTP
  sudo python3 src/main.py --show-whitelist         # Ver dispositivos autorizados
  sudo python3 src/main.py --export-csv             # Exportar datos existentes

Para ver las interfaces disponibles: ip link show
Para ver dispositivos en red: sudo arp-scan --localnet
        """
    )

    parser.add_argument(
        "--interface", "-i",
        type=str,
        default=None,
        help="Interfaz de red a monitorear (ej: eth0, wlan0). "
             "Por defecto usa NETWORK_INTERFACE del .env"
    )

    parser.add_argument(
        "--test-email",
        action="store_true",
        default=False,
        help="Enviar correo de prueba y salir (verifica configuración SMTP)"
    )

    parser.add_argument(
        "--show-whitelist",
        action="store_true",
        default=False,
        help="Mostrar dispositivos en la lista blanca y salir"
    )

    parser.add_argument(
        "--export-csv",
        action="store_true",
        default=False,
        help="Exportar datos de la base de datos a CSV y salir"
    )

    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        default=False,
        help="Mostrar logs de nivel DEBUG (más detallado)"
    )

    parser.add_argument(
        "--no-email",
        action="store_true",
        default=False,
        help="Desactivar envío de alertas por correo en esta sesión"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=None,
        metavar="SCORE",
        help="Umbral de AbuseIPDB para alerta crítica (0-100). "
             "Por defecto usa ABUSE_SCORE_THRESHOLD del .env"
    )

    return parser


# ====================================================================== #
#  FUNCIONES DE UTILIDAD CLI                                              #
# ====================================================================== #

def cmd_show_whitelist(whitelist: WhitelistChecker):
    """Muestra el contenido de la whitelist en formato tabla."""
    import json
    try:
        with open("config/whitelist.json", "r") as f:
            data = json.load(f)
    except Exception as e:
        console.print(f"[red]Error leyendo whitelist.json: {e}[/red]")
        return

    table = Table(
        title="📋 Dispositivos Autorizados (Whitelist)",
        box=box.ROUNDED,
        border_style="green",
        title_style="bold green",
        show_lines=True,
    )
    table.add_column("Tipo",   style="bold white", width=15)
    table.add_column("Valor",  style="green")

    for ip in data.get("authorized_ips", []):
        table.add_row("IP", ip)
    for mac in data.get("authorized_macs", []):
        table.add_row("MAC", mac)
    for net in data.get("authorized_networks", []):
        table.add_row("Red CIDR", net)

    console.print(table)

    status = whitelist.get_status()
    console.print(
        f"\n[dim]Total: {status['authorized_ips_count']} IPs | "
        f"{status['authorized_macs_count']} MACs | "
        f"{status['authorized_networks_count']} redes CIDR[/dim]"
    )


def cmd_export_csv(db: Database, dns_monitor=None):
    """Exporta todos los datos de la sesión a archivos CSV."""
    timestamp = get_timestamp_for_filename()
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)

    exports = [
        ("Violaciones",    db.get_recent_violations(limit=10000), f"reports/violations_{timestamp}.csv"),
        ("DNS Queries",    db.get_all_dns_for_export(),            f"reports/dns_queries_{timestamp}.csv"),
        ("HTTP Requests",  db.get_recent_http(limit=10000),        f"reports/http_requests_{timestamp}.csv"),
        ("Threat Events",  db.get_threat_events(limit=10000),      f"reports/threat_events_{timestamp}.csv"),
    ]

    for name, data, filepath in exports:
        if data:
            success = generate_csv(data, filepath)
            if success:
                console.print(f"  [green]✓[/green] {name}: [cyan]{filepath}[/cyan] ({len(data)} registros)")
            else:
                console.print(f"  [red]✗[/red] Error exportando {name}")
        else:
            console.print(f"  [dim]— {name}: Sin datos[/dim]")


# ====================================================================== #
#  FUNCIÓN PRINCIPAL                                                      #
# ====================================================================== #

def main():
    """
    Función principal del IDS. Orquesta todos los módulos.

    Flujo:
      1. Parsear args + cargar .env
      2. Inicializar DB + módulos
      3. Inyectar dependencias
      4. Ejecutar comando especial si se pasó (--test-email, etc.)
      5. Iniciar sniffer (bloqueante)
      6. Al salir (CTRL+C): generar reporte y cerrar limpiamente
    """
    # ── 1. Parsear argumentos ────────────────────────────────────────
    parser = build_arg_parser()
    args = parser.parse_args()

    # ── 2. Cargar .env ───────────────────────────────────────────────
    load_env()

    # Si se pide modo verbose, setear nivel de log
    if args.verbose:
        os.environ["LOG_LEVEL"] = "DEBUG"

    # Mostrar banner
    show_banner()

    # ── 3. Determinar interfaz de red ────────────────────────────────
    interface = (
        args.interface or
        get_env("NETWORK_INTERFACE", "eth0")
    )

    # Threshold opcional por CLI
    if args.threshold is not None:
        os.environ["ABUSE_SCORE_THRESHOLD"] = str(args.threshold)

    logger.info(
        f"Iniciando [bold]NetSentinel IDS[/bold] | "
        f"Interfaz: {interface} | "
        f"PID: {os.getpid()}"
    )

    # ── 4. Inicializar módulos ───────────────────────────────────────
    console.print(Rule("[dim]Inicializando módulos...[/dim]", style="dim"))

    # Base de datos
    db_path = get_env("DB_PATH", "ids.db")
    db = Database(db_path=db_path)
    logger.info(f"✓ Base de datos inicializada: [cyan]{db_path}[/cyan]")

    # Whitelist
    whitelist = WhitelistChecker(config_path="config/whitelist.json")
    cooldown = int(get_env("ALERT_COOLDOWN_SECONDS", "300"))
    whitelist.set_cooldown(cooldown)
    logger.info(f"✓ Whitelist cargada: {whitelist}")

    # Motor de alertas
    alert_engine = AlertEngine()
    logger.info(f"✓ AlertEngine inicializado")

    # DNS Monitor (se crea después de alert_engine para poder inyectarlo)
    dns_monitor = DNSMonitor(
        db=db,
        alert_engine=alert_engine,
        blacklist_path="config/blacklist.json",
        reports_dir=get_env("REPORTS_DIR", "reports"),
    )
    logger.info(f"✓ DNSMonitor inicializado: {dns_monitor}")

    # Threat Intelligence
    threat_intel = ThreatIntelEngine(
        db=db,
        alert_engine=alert_engine,
        forensic_engine=None,   # Se inyecta a continuación
    )
    logger.info(f"✓ ThreatIntelEngine inicializado: {threat_intel}")

    # Forensic Engine (se crea despues de threat_intel para inyectarlo)
    forensic_engine = ForensicEngine(
        db=db,
        alert_engine=alert_engine,
        reports_dir=get_env("REPORTS_DIR", "reports"),
    )
    logger.info(f"✓ ForensicEngine inicializado: {forensic_engine}")

    # Conectar ForensicEngine con ThreatIntelEngine
    threat_intel.forensic_engine = forensic_engine

    # Packet Sniffer
    sniffer = PacketSniffer(interface=interface)
    logger.info(f"✓ PacketSniffer listo en interfaz: [cyan]{interface}[/cyan]")

    # ── 5. Inyectar dependencias ─────────────────────────────────────
    # La whitelist necesita DB y alertas para funcionar
    whitelist.db            = db
    whitelist.alert_engine  = alert_engine

    # El sniffer recibe todos los módulos de análisis
    sniffer.whitelist_checker = whitelist
    sniffer.dns_monitor       = dns_monitor    # ← FASE 4
    sniffer.threat_intel      = threat_intel   # ← FASE 5
    sniffer.db                = db

    # Desactivar email si se pidió por CLI
    if args.no_email:
        alert_engine._email_enabled = False
        logger.info("[yellow]Alertas por correo desactivadas (--no-email)[/yellow]")

    console.print()

    # ── 6. Comandos especiales (no inician el sniffer) ───────────────
    if args.test_email:
        console.print(Rule("[bold yellow]Prueba de Correo SMTP[/bold yellow]", style="yellow"))
        console.print("Enviando correo de prueba...")
        success = alert_engine.send_test_email()
        if success:
            console.print("[green]✓ Correo enviado correctamente.[/green]")
            console.print(f"Revisa la bandeja de: [cyan]{alert_engine.recipient}[/cyan]")
        else:
            console.print("[red]✗ Error enviando correo. Revisa la configuración en .env[/red]")
        sys.exit(0 if success else 1)

    if args.show_whitelist:
        cmd_show_whitelist(whitelist)
        sys.exit(0)

    if args.export_csv:
        console.print(Rule("[bold magenta]Exportando datos a CSV[/bold magenta]", style="magenta"))
        cmd_export_csv(db, dns_monitor)
        sys.exit(0)

    # ── 7. Mostrar tabla de configuración ────────────────────────────
    show_config_table(
        interface, whitelist, alert_engine, db,
        dns_monitor=dns_monitor,
        threat_intel=threat_intel,
        forensic_engine=forensic_engine,
    )

    # ── 8. Iniciar captura ───────────────────────────────────────────
    console.print(
        Panel(
            f"[bold green]🚀 NetSentinel IDS ACTIVO[/bold green]\n"
            f"[dim]Monitoreando interfaz:[/dim] [bold cyan]{interface}[/bold cyan]\n"
            f"[dim]Iniciado:[/dim] [white]{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/white]\n\n"
            f"[dim]Presiona [bold]CTRL+C[/bold] para detener y generar reporte final[/dim]",
            style="green",
            border_style="bright_green",
        )
    )
    console.print()

    # Manejador de señal SIGINT (CTRL+C) para salida limpia
    def handle_shutdown(signum, frame):
        """Captura CTRL+C y realiza cierre limpio."""
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)

    try:
        # Bucle principal — bloqueante hasta CTRL+C
        sniffer.start()

    except KeyboardInterrupt:
        console.print()
        console.print(Rule("[bold yellow]Deteniendo NetSentinel IDS...[/bold yellow]", style="yellow"))

    except Exception as e:
        logger.error(f"Error crítico en el IDS: {e}", exc_info=True)

    finally:
        # ── 9. Cierre limpio ─────────────────────────────────────────
        sniffer.stop()

        # Mostrar estadísticas finales
        show_stats_table(sniffer, db)

        # Mostrar top dominios visitados (usando dns_monitor en memoria)
        show_top_domains(db, dns_monitor=dns_monitor, top_n=10)

        # Exportar todos los CSVs de DNS al salir
        if dns_monitor:
            console.print()
            console.print(Rule("[dim]Exportando reportes DNS/HTTP...[/dim]", style="dim"))
            reports = dns_monitor.export_all_reports()
            for name, path in reports.items():
                if path:
                    console.print(f"  [green]✓[/green] {name}: [cyan]{path}[/cyan]")

        # Exportar CSV automático al salir (violaciones, amenazas)
        auto_export = get_env("AUTO_EXPORT_CSV", "true").lower() == "true"
        if auto_export:
            console.print()
            console.print(Rule("[dim]Exportando reportes de eventos...[/dim]", style="dim"))
            cmd_export_csv(db, dns_monitor)

        # Cerrar base de datos
        db.close()

        console.print()
        console.print(
            Panel(
                "[bold cyan]NetSentinel IDS finalizado correctamente.[/bold cyan]\n"
                f"[dim]Los logs están en: [white]logs/[/white][/dim]\n"
                f"[dim]Los reportes CSV están en: [white]reports/[/white][/dim]\n"
                f"[dim]La base de datos está en: [white]{db_path}[/white][/dim]",
                style="cyan",
                border_style="bright_cyan"
            )
        )


# ====================================================================== #
#  PUNTO DE ENTRADA                                                       #
# ====================================================================== #

if __name__ == "__main__":
    # Verificar que se está ejecutando con Python 3.10+
    if sys.version_info < (3, 10):
        print(
            f"ERROR: NetSentinel IDS requiere Python 3.10 o superior.\n"
            f"Versión actual: {sys.version}\n"
            f"Actualiza con: sudo apt install python3.11"
        )
        sys.exit(1)

    # Advertencia si no se ejecuta como root (necesario para Scapy)
    if os.geteuid() != 0:
        print(
            "\n⚠  ADVERTENCIA: NetSentinel IDS debe ejecutarse como root "
            "para capturar paquetes de red.\n"
            "   Ejecuta con: sudo python3 src/main.py\n"
        )
        # No salir: permitir ejecución limitada para pruebas en Windows/sin red
        # sys.exit(1)

    main()
