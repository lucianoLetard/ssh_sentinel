#!/usr/bin/env python3
import os
import subprocess
import sys
import logging
import re
from datetime import datetime
import smtplib
from email.mime.text import MIMEText
import shutil
import time
import json
from pathlib import Path
def limpiar_terminal():
    """Limpia la terminal"""
    os.system('clear' if os.name == 'posix' else 'cls')
print("="*55)
print("")
print("*INICIALIZACIÓN AUTOMÁTICA DEL SERVICIO*")

# ================= CONFIGURACIÓN DE SERVICIO DAEMON =================
DEMON_SCRIPT_PATH = "/usr/local/bin/ssh_security_daemon.py"
SERVICE_NAME = "ssh-security-monitor"
SERVICE_FILE = f"/etc/systemd/system/{SERVICE_NAME}.service"
CONFIG_FILE = "/etc/ssh_security_monitor.json"
EMAIL_CONFIG_FILE = "/etc/ssh_security_email.json"

def iniciar_servicios():
    """Inicia SSH y Fail2ban con mensajes claros"""
    print("\n🛡️ Comprobando estado de servicios...")
    
    # SSH
    print("\n📡 SSH:")
    if os.system("systemctl is-active ssh > /dev/null 2>&1") == 0:
        print("   ✅ Ya está activo")
    else:
        print("   ⚡ Iniciando SSH...")
        if os.system("systemctl start ssh") == 0:
            print("   ✅ Iniciado correctamente")
        else:
            print("   ❌ Error al iniciar SSH")
    
    # Habilitar SSH al arranque
    print("   ⚙️ Habilitando en el arranque...")
    os.system("systemctl enable ssh > /dev/null 2>&1")
    print("   ✅ Configurado para iniciar automáticamente")
    
    # Fail2ban
    print("\n🔒 Fail2ban:")
    if os.system("systemctl is-active fail2ban > /dev/null 2>&1") == 0:
        print("   ✅ Ya está activo")
    else:
        print("   ⚡ Iniciando Fail2ban...")
        if os.system("systemctl start fail2ban") == 0:
            print("   ✅ Iniciado correctamente")
        else:
            print("   ⚠️ Fail2ban no instalado o error al iniciar")
    
    print("\n" + "-"*55)

# Ejecutar inmediatamente
iniciar_servicios()

SECURITY_EMAIL = os.getenv("SECURITY_EMAIL")
SMTP_USER = os.getenv("SMTP_USER")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")

SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 465

FAIL2BAN_LOG = "/var/log/fail2ban.log"
JAIL_LOCAL_PATH = "/etc/fail2ban/jail.local"
SSHD_CONFIG = "/etc/ssh/sshd_config"

REPORT_DIR = "reports"
LOG_DIR = "logs"
LOG_FILE = f"{LOG_DIR}/script.log"

os.makedirs(REPORT_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s")

def run_command(cmd, fatal=True):
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode != 0 and fatal:
        print(f"❌ Error ejecutando: {' '.join(cmd)}")
        sys.exit(1)
    return result.stdout.strip()

def check_root():
    if os.geteuid() != 0:
        print("❌ Ejecutar como root")
        sys.exit(1)

def ensure_ssh():
    run_command(["systemctl", "enable", "ssh"], fatal=False)
    run_command(["systemctl", "start", "ssh"], fatal=False)

def install_fail2ban():
    run_command(["apt", "update"])
    run_command(["apt", "install", "-y", "fail2ban"])

def configure_fail2ban():
    jail = """[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 3
backend = systemd

[sshd]
enabled = true
port = ssh
logpath = /var/log/auth.log
"""
    with open(JAIL_LOCAL_PATH, "w") as f:
        f.write(jail)

def start_fail2ban():
    run_command(["systemctl", "enable", "fail2ban"])
    run_command(["systemctl", "restart", "fail2ban"])

def verify_jail():
    subprocess.run(["fail2ban-client", "status", "sshd"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def parse_intrusions():
    """Obtiene TODAS las IPs baneadas del historial de fail2ban"""
    intrusions = {}
    if not os.path.exists(FAIL2BAN_LOG):
        return intrusions

    pattern = re.compile(r"Ban (\d+\.\d+\.\d+\.\d+)")
    with open(FAIL2BAN_LOG, "r") as log:
        for line in log:
            m = pattern.search(line)
            if m:
                ip = m.group(1)
                intrusions[ip] = intrusions.get(ip, 0) + 1
    return intrusions

def get_currently_banned_ips():
    """Obtiene las IPs actualmente bloqueadas por fail2ban - VERSIÓN NFTABLES"""
    banned_ips = []
    
    try:
        print("\n🔍 Buscando IPs bloqueadas...")
        
        # MÉTODO 1: fail2ban-client (principal)
        try:
            result = subprocess.run(
                ["fail2ban-client", "status", "sshd"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                print("  ✅ Usando fail2ban-client status sshd")
                lines = result.stdout.split('\n')
                in_banned_section = False
                
                for line in lines:
                    line = line.strip()
                    
                    if "Banned IP list:" in line:
                        in_banned_section = True
                        # Extraer IPs de esta línea también
                        ips_in_line = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', line)
                        for ip in ips_in_line:
                            if ip not in banned_ips:
                                banned_ips.append(ip)
                                print(f"    • IP bloqueada: {ip}")
                        continue
                    
                    if in_banned_section:
                        if not line:  # Línea vacía termina sección
                            break
                        
                        ips_in_line = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', line)
                        for ip in ips_in_line:
                            if ip not in banned_ips:
                                banned_ips.append(ip)
                                print(f"    • IP bloqueada: {ip}")
            else:
                print(f"  ⚠️ fail2ban-client error: {result.stderr}")
                
        except Exception as e:
            print(f"  ⚠️ Error método 1: {e}")
        
        # MÉTODO 2: nftables (para sistemas nuevos)
        try:
            print("\n  🔍 Verificando nftables...")
            result = subprocess.run(
                ["nft", "list", "set", "inet", "f2b-table", "addr-set-sshd"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5
            )
            
            if result.returncode == 0:
                print("  ✅ Encontrado set en nftables")
                for line in result.stdout.split('\n'):
                    line = line.strip()
                    # Buscar IPs en el set: ej. "192.168.1.5,"
                    ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                    if ip_match:
                        ip = ip_match.group(1)
                        if ip not in banned_ips:
                            banned_ips.append(ip)
                            print(f"    • IP en nftables: {ip}")
            else:
                # Intentar método alternativo
                print("  ⚠️ Set no encontrado, buscando en ruleset completo...")
                result2 = subprocess.run(
                    ["nft", "list", "ruleset"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=5
                )
                
                if result2.returncode == 0:
                    lines = result2.stdout.split('\n')
                    in_set = False
                    
                    for line in lines:
                        line = line.strip()
                        
                        if "set addr-set-sshd" in line:
                            in_set = True
                            continue
                        
                        if in_set:
                            if line.endswith("}"):  # Fin del set
                                break
                            
                            ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', line)
                            if ip_match:
                                ip = ip_match.group(1)
                                if ip not in banned_ips:
                                    banned_ips.append(ip)
                                    print(f"    • IP en ruleset: {ip}")
                                    
        except Exception as e:
            print(f"  ⚠️ Error método nftables: {e}")
        
        # MÉTODO 3: iptables (para compatibilidad con sistemas viejos)
        try:
            result = subprocess.run(
                ["iptables", "-L", "f2b-sshd", "-n", "--line-numbers"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=3
            )
            
            if result.returncode == 0:
                print("\n  🔍 Verificando iptables (legacy)...")
                for line in result.stdout.split('\n'):
                    if "DROP" in line or "REJECT" in line:
                        parts = line.split()
                        if len(parts) >= 4:
                            ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', parts[3])
                            if ip_match:
                                ip = ip_match.group(1)
                                if '/' in ip:
                                    ip = ip.split('/')[0]
                                if ip not in banned_ips:
                                    banned_ips.append(ip)
                                    print(f"    • IP en iptables: {ip}")
        except:
            pass  # iptables no disponible, es normal
        
        print(f"\n✅ Total IPs bloqueadas detectadas: {len(banned_ips)}")
        if banned_ips:
            print(f"   IPs: {', '.join(banned_ips)}")
        
    except Exception as e:
        print(f"❌ Error obteniendo IPs bloqueadas: {e}")
    
    return banned_ips

def get_active_ssh_connections():
    """Obtiene conexiones SSH activas con información detallada - VERSIÓN CORREGIDA"""
    connections = []
    try:
        # Usar ss para obtener conexiones SSH en puerto 22
        cmd = ["ss", "-tpan", "sport = :22"]
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        
        if result.returncode == 0:
            for line in result.stdout.split('\n'):
                if 'ESTAB' in line and ':22' in line:
                    parts = line.split()
                    if len(parts) >= 5:
                        foreign_addr = parts[4]
                        # Extraer IP correctamente (puede ser IPv4 o IPv6)
                        if ']:' in foreign_addr:  # IPv6
                            ip = foreign_addr.split(']:')[0] + ']'
                            ip = ip.replace('[', '')
                        else:  # IPv4
                            ip = foreign_addr.split(':')[0] if ':' in foreign_addr else foreign_addr
                        
                        # Obtener PID y usuario
                        for part in parts:
                            if 'pid=' in part:
                                pid = part.split('=')[1].split(',')[0]
                                
                                # Obtener usuario del proceso
                                try:
                                    cmd_user = ["ps", "-o", "user=", "-p", pid]
                                    user_result = subprocess.run(cmd_user, stdout=subprocess.PIPE, text=True)
                                    user = user_result.stdout.strip()
                                    if not user:
                                        # Si no se puede obtener, intentar con who
                                        cmd_who = ["who"]
                                        who_result = subprocess.run(cmd_who, stdout=subprocess.PIPE, text=True)
                                        for who_line in who_result.stdout.split('\n'):
                                            if ip in who_line:
                                                user = who_line.split()[0]
                                                break
                                        else:
                                            user = "sshd"
                                except:
                                    user = "Desconocido"
                                
                                # Obtener tiempo de conexión
                                try:
                                    cmd_time = ["ps", "-o", "etime=", "-p", pid]
                                    time_result = subprocess.run(cmd_time, stdout=subprocess.PIPE, text=True)
                                    connection_time = time_result.stdout.strip()
                                    if not connection_time:
                                        connection_time = "N/A"
                                except:
                                    connection_time = "N/A"
                                
                                connections.append({
                                    'ip': ip,
                                    'user': user,
                                    'pid': pid,
                                    'connection_time': connection_time,
                                    'status': 'ACTIVE',
                                    'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                                })
                                break
        
        # Verificar también conexiones en otros puertos SSH comunes
        for port in [2222, 222, 22222]:
            cmd = ["ss", "-tpan", f"sport = :{port}"]
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'ESTAB' in line and f':{port}' in line:
                        parts = line.split()
                        if len(parts) >= 5:
                            foreign_addr = parts[4]
                            ip = foreign_addr.split(':')[0] if ':' in foreign_addr else foreign_addr
                            
                            for part in parts:
                                if 'pid=' in part:
                                    pid = part.split('=')[1].split(',')[0]
                                    connections.append({
                                        'ip': ip,
                                        'user': 'sshd',
                                        'pid': pid,
                                        'connection_time': 'N/A',
                                        'status': 'ACTIVE',
                                        'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                                    })
                                    break
    
    except Exception as e:
        print(f"⚠️ Error obteniendo conexiones: {e}")
    
    return connections

def ban_ip(ip_address):
    """Bloquea una IP usando fail2ban"""
    try:
        print(f"🔒 Bloqueando IP: {ip_address}")
        result = subprocess.run(
            ["fail2ban-client", "set", "sshd", "banip", ip_address],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        if result.returncode == 0:
            print(f"✅ IP {ip_address} bloqueada exitosamente")
            # Verificar que realmente quedó bloqueada
            time.sleep(1)
            banned_ips = get_currently_banned_ips()
            if ip_address in banned_ips:
                print(f"✅ Verificación: IP {ip_address} confirmada en lista de bloqueadas")
            else:
                print(f"⚠️ Advertencia: IP {ip_address} no aparece en lista de bloqueadas")
            return True
        else:
            print(f"❌ Error al bloquear IP {ip_address}: {result.stderr}")
            return False
            
    except Exception as e:
        print(f"❌ Error al bloquear IP: {e}")
        return False

def unban_ip(ip_address):
    """Desbloquea una IP usando fail2ban"""
    try:
        print(f"🔓 Intentando desbloquear IP: {ip_address}")
        
        # Método 1: Usar fail2ban-client
        result = subprocess.run(
            ["fail2ban-client", "set", "sshd", "unbanip", ip_address],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        if result.returncode == 0:
            print(f"✅ IP {ip_address} desbloqueada exitosamente")
            return True
        
        # Método 2: Si falla, intentar con iptables directamente
        print("⚠️ Usando método alternativo...")
        
        # Intentar eliminar reglas DROP
        subprocess.run(["iptables", "-D", "f2b-sshd", "-s", ip_address, "-j", "DROP"], 
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        # Intentar eliminar reglas REJECT
        subprocess.run(["iptables", "-D", "f2b-sshd", "-s", ip_address, "-j", "REJECT"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        # También intentar con formato con máscara
        subprocess.run(["iptables", "-D", "f2b-sshd", "-s", f"{ip_address}/32", "-j", "DROP"], 
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        # Método 3: Limpiar de fail2ban sqlite db si existe
        fail2ban_db = "/var/lib/fail2ban/fail2ban.sqlite3"
        if os.path.exists(fail2ban_db):
            print("⚠️ Limpiando base de datos de fail2ban...")
            import sqlite3
            try:
                conn = sqlite3.connect(fail2ban_db)
                cursor = conn.cursor()
                cursor.execute("DELETE FROM bans WHERE ip = ?", (ip_address,))
                conn.commit()
                conn.close()
                print(f"✅ Base de datos limpiada para IP {ip_address}")
            except Exception as db_error:
                print(f"⚠️ Error limpiando base de datos: {db_error}")
        
        # Verificar que realmente se desbloqueó
        time.sleep(1)
        banned_ips = get_currently_banned_ips()
        if ip_address not in banned_ips:
            print(f"✅ IP {ip_address} desbloqueada (método alternativo)")
            return True
        else:
            print(f"❌ IP {ip_address} sigue bloqueada después de intentos")
            return False
            
    except Exception as e:
        print(f"❌ Error al desbloquear IP: {e}")
        return False

def disconnect_user(ip_address):
    """Desconecta un usuario por IP"""
    try:
        # Buscar PIDs de conexiones SSH para esa IP
        result = subprocess.run(
            ["ss", "-tpan", "sport = :22"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        
        pids_to_kill = []
        for line in result.stdout.split('\n'):
            if ip_address in line and 'ESTAB' in line:
                # Extraer PID
                parts = line.split()
                for part in parts:
                    if 'pid=' in part:
                        pid = part.split('=')[1].split(',')[0]
                        pids_to_kill.append(pid)
        
        # Matar los procesos
        if pids_to_kill:
            for pid in pids_to_kill:
                subprocess.run(["kill", "-9", pid], 
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print(f"🔓 Usuario desconectado de {ip_address}")
            return True
        else:
            print(f"⚠️ No se encontraron conexiones activas para {ip_address}")
            return False
            
    except Exception as e:
        print(f"❌ Error al desconectar usuario: {e}")
        return False

def generate_report(intrusions, active_connections=[], actions_taken=[], banned_ips=[]):
    """Genera reporte con intrusiones, conexiones activas y acciones tomadas"""
    if not intrusions and not active_connections and not actions_taken and not banned_ips:
        return None

    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    path = f"{REPORT_DIR}/security_report_{ts}.txt"

    with open(path, "w") as f:
        f.write("=== REPORTE DE SEGURIDAD SSH ===\n")
        f.write(f"Generado: {ts}\n")
        f.write(f"Máquina: {os.uname().nodename}\n\n")
        
        # Sección 1: IPs actualmente bloqueadas
        f.write("=== IPs ACTUALMENTE BLOQUEADAS ===\n")
        if banned_ips:
            for ip in banned_ips:
                f.write(f"IP: {ip}\n")
                # Mostrar información adicional si está disponible
                try:
                    result = subprocess.run(
                        ["fail2ban-client", "get", "sshd", "banned", ip],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True
                    )
                    if result.returncode == 0 and result.stdout.strip():
                        f.write(f"     Estado: {result.stdout.strip()}\n")
                except:
                    pass
        else:
            f.write("No hay IPs bloqueadas actualmente\n")
        
        f.write("\n")
        
        # Sección 2: IPs baneadas (historial)
        f.write("=== IPs BANEADAS (Historial de intrusiones) ===\n")
        if intrusions:
            for ip, count in intrusions.items():
                f.write(f"IP: {ip} | Intentos: {count}\n")
        else:
            f.write("No hay intrusiones en el historial\n")
        
        f.write("\n")
        
        # Sección 3: Conexiones activas
        f.write("=== CONEXIONES SSH ACTIVAS ===\n")
        if active_connections:
            for conn in active_connections:
                f.write(f"IP: {conn['ip']} | Usuario: {conn['user']} | ")
                f.write(f"PID: {conn['pid']} | Tiempo: {conn['connection_time']} | ")
                f.write(f"Desde: {conn['timestamp']}\n")
        else:
            f.write("No hay conexiones activas\n")
        
        f.write("\n")
        
        # Sección 4: Acciones tomadas
        f.write("=== ACCIONES TOMADAS ===\n")
        if actions_taken:
            for action in actions_taken:
                f.write(f"{action}\n")
        else:
            f.write("No se tomaron acciones\n")
        
        # Sección 5: Estadísticas
        f.write("\n=== ESTADÍSTICAS ===\n")
        f.write(f"Total IPs bloqueadas actualmente: {len(banned_ips)}\n")
        f.write(f"Total IPs en historial: {len(intrusions)}\n")
        f.write(f"Total conexiones activas: {len(active_connections)}\n")
        f.write(f"Total acciones tomadas: {len(actions_taken)}\n")
        
        # Sección 6: Verificación manual (para debug)
        f.write("\n=== VERIFICACIÓN MANUAL ===\n")
        f.write("Comandos para verificar manualmente:\n")
        f.write("  fail2ban-client status sshd\n")
        f.write("  fail2ban-client get sshd banip --with-time\n")
        f.write("  iptables -L f2b-sshd -n --line-numbers\n")

    print(f"📄 Reporte generado: {path}")
    return path

def send_email(report_path, subject_suffix=""):
    """Envía un reporte por email - VERSIÓN COMPLETAMENTE CORREGIDA"""
    # Primero intentar cargar configuración de archivo
    email_config = {}
    if os.path.exists(EMAIL_CONFIG_FILE):
        try:
            with open(EMAIL_CONFIG_FILE, 'r') as f:
                email_config = json.load(f)
                # Usar configuración de archivo si está disponible
                if email_config.get("security_email"):
                    SECURITY_EMAIL_ACTUAL = email_config["security_email"]
                else:
                    SECURITY_EMAIL_ACTUAL = SECURITY_EMAIL
                    
                if email_config.get("smtp_user"):
                    SMTP_USER_ACTUAL = email_config["smtp_user"]
                else:
                    SMTP_USER_ACTUAL = SMTP_USER
                    
                if email_config.get("smtp_password"):
                    SMTP_PASSWORD_ACTUAL = email_config["smtp_password"]
                else:
                    SMTP_PASSWORD_ACTUAL = SMTP_PASSWORD
                    
                if email_config.get("smtp_server"):
                    SMTP_SERVER_ACTUAL = email_config["smtp_server"]
                else:
                    SMTP_SERVER_ACTUAL = SMTP_SERVER
                    
                if email_config.get("smtp_port"):
                    SMTP_PORT_ACTUAL = email_config["smtp_port"]
                else:
                    SMTP_PORT_ACTUAL = SMTP_PORT
        except:
            SECURITY_EMAIL_ACTUAL = SECURITY_EMAIL
            SMTP_USER_ACTUAL = SMTP_USER
            SMTP_PASSWORD_ACTUAL = SMTP_PASSWORD
            SMTP_SERVER_ACTUAL = SMTP_SERVER
            SMTP_PORT_ACTUAL = SMTP_PORT
    else:
        SECURITY_EMAIL_ACTUAL = SECURITY_EMAIL
        SMTP_USER_ACTUAL = SMTP_USER
        SMTP_PASSWORD_ACTUAL = SMTP_PASSWORD
        SMTP_SERVER_ACTUAL = SMTP_SERVER
        SMTP_PORT_ACTUAL = SMTP_PORT
    
    # Verificar configuración
    if not all([SECURITY_EMAIL_ACTUAL, SMTP_USER_ACTUAL, SMTP_PASSWORD_ACTUAL]):
        print("⚠️ SMTP no configurado")
        print("   Configuración encontrada:")
        print(f"   Email destino: {SECURITY_EMAIL_ACTUAL or 'No configurado'}")
        print(f"   Usuario SMTP: {SMTP_USER_ACTUAL or 'No configurado'}")
        print(f"   Contraseña: {'*' * len(SMTP_PASSWORD_ACTUAL) if SMTP_PASSWORD_ACTUAL else 'No configurado'}")
        print("\n💡 Soluciones:")
        print("   1. Configura variables de entorno:")
        print("      export SECURITY_EMAIL='email' SMTP_USER='user' SMTP_PASSWORD='pass'")
        print("   2. O configura desde el menú: Opción 2 → Opción 8")
        return False

    try:
        print(f"\n📧 PREPARANDO ENVÍO DE EMAIL")
        print(f"   Servidor: {SMTP_SERVER_ACTUAL}:{SMTP_PORT_ACTUAL}")
        print(f"   De: {SMTP_USER_ACTUAL}")
        print(f"   Para: {SECURITY_EMAIL_ACTUAL}")
        print(f"   Reporte: {report_path}")
        
        with open(report_path) as f:
            body = f.read()

        msg = MIMEText(body)
        msg["Subject"] = f"🚨 Reporte Seguridad SSH - {os.uname().nodename} {subject_suffix}"
        msg["From"] = SMTP_USER_ACTUAL
        msg["To"] = SECURITY_EMAIL_ACTUAL

        # Configuración SMTP
        print(f"   Conectando a {SMTP_SERVER_ACTUAL}:{SMTP_PORT_ACTUAL}...")
        if SMTP_PORT_ACTUAL == 465:
            server = smtplib.SMTP_SSL(SMTP_SERVER_ACTUAL, SMTP_PORT_ACTUAL, timeout=15)
        else:
            server = smtplib.SMTP(SMTP_SERVER_ACTUAL, SMTP_PORT_ACTUAL, timeout=15)
            server.starttls()
        
        print(f"   Autenticando como {SMTP_USER_ACTUAL}...")
        server.login(SMTP_USER_ACTUAL, SMTP_PASSWORD_ACTUAL)
        
        print(f"   Enviando mensaje...")
        server.send_message(msg)
        server.quit()

        print("\n" + "="*60)
        print("EMAIL ENVIADO EXITOSAMENTE ✅ ")
        print("="*60)
        print(f"📧 Destinatario: {SECURITY_EMAIL_ACTUAL}")
        print(f"📄 Reporte adjunto: {report_path}")
        print(f"📎 Tamaño: {os.path.getsize(report_path)} bytes")
        print(f"⏰ Hora: {datetime.now().strftime('%H:%M:%S')}")
        print("="*60)
        
        return True
        
    except smtplib.SMTPAuthenticationError as e:
        print("\n❌❌❌ ERROR DE AUTENTICACIÓN SMTP ❌❌❌")
        print(f"Código: {e.smtp_code}")
        print(f"Mensaje: {e.smtp_error}")
        print("\n💡 Para Gmail/Google:")
        print("   1. Ve a: https://myaccount.google.com/apppasswords")
        print("   2. Genera una 'App Password' para 'Mail'")
        print("   3. Úsala en lugar de tu contraseña normal")
        print("   4. Comando: export SMTP_PASSWORD='tu_app_password'")
        return False
        
    except smtplib.SMTPException as e:
        print(f"\n❌ Error SMTP: {e}")
        return False
        
    except Exception as e:
        print(f"\n❌ Error inesperado enviando email: {e}")
        import traceback
        traceback.print_exc()
        return False

# ================= CÓDIGO DEL DAEMON/MONITOR =================

def crear_script_daemon():
    """Crea el script del demonio para monitoreo en tiempo real - VERSIÓN CORREGIDA CON LOGS SEGUROS"""
    daemon_code = '''#!/usr/bin/env python3
"""
DEMONIO DE MONITOREO SSH EN TIEMPO REAL
Servicio que corre en segundo plano y envía alertas automáticas
"""
import os
import sys
import time
import logging
import subprocess
import re
import json
from datetime import datetime
import smtplib
from email.mime.text import MIMEText
from pathlib import Path

# Configuración
CONFIG_FILE = "/etc/ssh_security_monitor.json"
EMAIL_CONFIG_FILE = "/etc/ssh_security_email.json"
FAIL2BAN_LOG = "/var/log/fail2ban.log"
LOG_DIR = "/var/log/ssh_security"  # Directorio dedicado
LOG_FILE = os.path.join(LOG_DIR, "daemon.log")  # Archivo de log dentro del directorio

# Crear directorio de logs si no existe (con permisos correctos)
try:
    os.makedirs(LOG_DIR, exist_ok=True)
    # Asegurar permisos
    subprocess.run(["chmod", "755", LOG_DIR], check=False)
    subprocess.run(["chown", "root:root", LOG_DIR], check=False)
except:
    pass  # Si falla, se intentará más tarde

# Configurar logging - VERSIÓN SEGURA
try:
    # Intentar configurar logging a archivo
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=[
            logging.FileHandler(LOG_FILE),
            logging.StreamHandler(sys.stdout)
        ]
    )
except Exception as e:
    # Si falla el archivo, usar solo consola
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)]
    )
    logging.warning(f"No se pudo configurar log a archivo: {e}")
    logging.info(f"Usando solo logging por consola")

class SSHSecurityDaemon:
    def __init__(self):
        self.last_position = 0
        self.already_alerted = []
        self.config = self.load_config()
        self.email_config = self.load_email_config()
        
    def load_config(self):
        """Carga la configuración desde archivo JSON"""
        default_config = {
            "alert_on_ban": True,
            "check_interval": 5,
            "email_alerts": True,
            "max_alerts_per_ip": 3
        }
        
        try:
            if os.path.exists(CONFIG_FILE):
                with open(CONFIG_FILE, 'r') as f:
                    config = json.load(f)
                    # Actualizar con valores por defecto si faltan
                    for key, value in default_config.items():
                        if key not in config:
                            config[key] = value
                    return config
        except Exception as e:
            logging.error(f"Error cargando configuración: {e}")
        
        return default_config
    
    def load_email_config(self):
        """Carga configuración de email"""
        email_config = {
            "smtp_server": "smtp.gmail.com",
            "smtp_port": 465,
            "security_email": "",
            "smtp_user": "",
            "smtp_password": ""
        }
        
        # Intentar cargar desde archivo
        if os.path.exists(EMAIL_CONFIG_FILE):
            try:
                with open(EMAIL_CONFIG_FILE, 'r') as f:
                    file_config = json.load(f)
                    email_config.update(file_config)
            except Exception as e:
                logging.error(f"Error cargando configuración de email: {e}")
        
        # Variables de entorno tienen menor prioridad que archivo de configuración
        # Solo usar si no están en archivo
        if not email_config["security_email"]:
            email_config["security_email"] = os.getenv("SECURITY_EMAIL", "")
        if not email_config["smtp_user"]:
            email_config["smtp_user"] = os.getenv("SMTP_USER", "")
        if not email_config["smtp_password"]:
            email_config["smtp_password"] = os.getenv("SMTP_PASSWORD", "")
        
        return email_config
    
    def is_email_configured(self):
        """Verifica si el email está configurado correctamente"""
        required = ["security_email", "smtp_user", "smtp_password"]
        for field in required:
            if not self.email_config.get(field):
                logging.warning(f"Campo de email faltante: {field}")
                return False
        return True
    
    def send_immediate_alert(self, ip, log_line):
        """Envía alerta inmediata por email"""
        if not self.config.get("email_alerts", True):
            logging.debug("Alertas por email desactivadas en configuración")
            return
        
        if not self.is_email_configured():
            logging.warning("Email no configurado completamente. Verifica:")
            logging.warning(f"1. Archivo: {EMAIL_CONFIG_FILE}")
            logging.warning(f"2. Variables de entorno: SECURITY_EMAIL, SMTP_USER, SMTP_PASSWORD")
            return
        
        try:
            subject = f"🚨 INTENTO DE INTRUSIÓN AL SERVICO SSH DETECTADA - {ip}"
            body = f"""
            ⚠️ ALERTA DE SEGURIDAD INMEDIATA ⚠️
            
            Se ha detectado un intento de intrusión al servicio SSH en tiempo real:
            
            • IP ATACANTE: {ip}
            • SERVIDOR: {os.uname().nodename}
            • HORA: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
            • LOG: {log_line}
            
            Acción tomada: La IP ha sido bloqueada automáticamente por fail2ban.
            
            --------------------------------
            SSH Security Monitor Daemon
            Sistema de monitoreo 24/7
            """
            
            msg = MIMEText(body)
            msg["Subject"] = subject
            msg["From"] = self.email_config["smtp_user"]
            msg["To"] = self.email_config["security_email"]
            
            # Enviar email
            server = smtplib.SMTP_SSL(
                self.email_config["smtp_server"], 
                self.email_config["smtp_port"], 
                timeout=15
            )
            server.login(
                self.email_config["smtp_user"], 
                self.email_config["smtp_password"]
            )
            server.send_message(msg)
            server.quit()
            
            logging.info(f"📧 Alerta enviada exitosamente para IP: {ip}")
            
        except smtplib.SMTPAuthenticationError:
            logging.error("❌ Error de autenticación SMTP. Verifica usuario/contraseña.")
            logging.error("💡 Para Gmail, usa una 'App Password'")
        except Exception as e:
            logging.error(f"❌ Error enviando alerta: {e}")
    
    def monitor_logs(self):
        """Monitorea el log de fail2ban en tiempo real"""
        logging.info("🚀 Demonio de monitoreo SSH iniciado")
        logging.info(f"Monitoreando: {FAIL2BAN_LOG}")
        
        if not os.path.exists(FAIL2BAN_LOG):
            logging.error(f"Archivo de log no encontrado: {FAIL2BAN_LOG}")
            logging.info("Intentando crear archivo de log...")
            try:
                Path(FAIL2BAN_LOG).touch()
                logging.info(f"Archivo creado: {FAIL2BAN_LOG}")
            except Exception as e:
                logging.error(f"No se pudo crear archivo: {e}")
                return
        
        # Obtener tamaño inicial del archivo
        if os.path.exists(FAIL2BAN_LOG):
            try:
                self.last_position = os.path.getsize(FAIL2BAN_LOG)
            except:
                self.last_position = 0
        
        check_interval = self.config.get("check_interval", 5)
        
        while True:
            try:
                with open(FAIL2BAN_LOG, 'r') as f:
                    # Ir a la última posición leída
                    f.seek(self.last_position)
                    
                    # Leer nuevas líneas
                    new_lines = f.readlines()
                    self.last_position = f.tell()
                    
                    # Procesar cada nueva línea
                    for line in new_lines:
                        self.process_log_line(line.strip())
                
                # Esperar antes de revisar nuevamente
                time.sleep(check_interval)
                
            except KeyboardInterrupt:
                logging.info("Demonio detenido por usuario")
                break
            except FileNotFoundError:
                logging.error(f"Archivo de log desapareció: {FAIL2BAN_LOG}")
                time.sleep(10)
            except Exception as e:
                logging.error(f"Error en monitor: {str(e)}")
                time.sleep(10)
    
    def process_log_line(self, line):
        """Procesa una línea del log en busca de intrusiones"""
        # Buscar baneos nuevos
        ban_pattern = re.compile(r'Ban (\\d+\\.\\d+\\.\\d+\\.\\d+)')
    unban_pattern = re.compile(r'Unban (\\d+\\.\\d+\\.\\d+\\.\\d+)')
        
        ban_match = ban_pattern.search(line)
        unban_match = unban_pattern.search(line)
        
        if ban_match:
            ip = ban_match.group(1)
            
            # Evitar alertas duplicadas excesivas
            alert_count = self.already_alerted.count(ip)
            max_alerts = self.config.get("max_alerts_per_ip", 3)
            
            if alert_count < max_alerts:
                self.already_alerted.append(ip)
                logging.warning(f"🚨 Intrusión detectada: {ip}")
                
                if self.config.get("alert_on_ban", True):
                    self.send_immediate_alert(ip, line)
            else:
                logging.debug(f"IP {ip} ya alertada {alert_count} veces (límite: {max_alerts})")
        
        elif unban_match:
            ip = unban_match.group(1)
            logging.info(f"IP desbloqueada: {ip}")
    
    def run(self):
        """Ejecuta el demonio"""
        print("="*60)
        print("👁️  DEMONIO DE MONITOREO SSH - MODO TIEMPO REAL")
        print("="*60)
        print(f"• Monitoreando: {FAIL2BAN_LOG}")
        print(f"• Intervalo de chequeo: {self.config.get('check_interval', 5)}s")
        print(f"• Alertas por email: {'✅ Activado' if self.config.get('email_alerts') and self.is_email_configured() else '❌ Desactivado/No configurado'}")
        print(f"• Log: {LOG_FILE if os.path.exists(LOG_DIR) else 'Consola solamente'}")
        print(f"• Configuración: {CONFIG_FILE}")
        print("="*60)
        print("Este demonio correrá en segundo plano hasta ser detenido.")
        print("Para detener: sudo systemctl stop ssh-security-monitor")
        print("="*60)
        
        self.monitor_logs()

if __name__ == "__main__":
    try:
        # Verificar si somos root
        if os.geteuid() != 0:
            print("❌ Este demonio debe ejecutarse como root")
            sys.exit(1)
        
        daemon = SSHSecurityDaemon()
        daemon.run()
        
    except Exception as e:
        logging.error(f"Error fatal en demonio: {e}")
        sys.exit(1)
'''
    return daemon_code

# ================= GESTIÓN DEL DAEMON =================

def verificar_demonio_activo():
    """Verifica si el demonio está corriendo"""
    try:
        result = subprocess.run(["systemctl", "is-active", SERVICE_NAME],
                              capture_output=True, text=True)
        return result.returncode == 0
    except:
        return False
       
def verificar_demonio_instalado_completo():
    """Verifica si el demonio está completamente instalado - VERSIÓN CORREGIDA"""
    # Verificar si existe el servicio
    if not os.path.exists(SERVICE_FILE):
        return False
    
    # Verificar si existe el script del demonio
    if not os.path.exists(DEMON_SCRIPT_PATH):
        return False
    
    # Verificar si el servicio está configurado correctamente
    try:
        with open(SERVICE_FILE, 'r') as f:
            content = f.read()
            # Verificar que use el script Python directamente, no un wrapper
            if DEMON_SCRIPT_PATH not in content:
                print("⚠️  Servicio detectado pero no apunta al script correcto")
                return False
    except:
        return False
    
    # Verificar si existe archivo de configuración
    if not os.path.exists(CONFIG_FILE):
        print("⚠️  Archivo de configuración no encontrado")
        return False
    
    return True

def instalar_daemon():
    """Instala y activa el demonio de monitoreo - VERSIÓN CORREGIDA"""
    print("\n" + "="*60)
    print("🔄 INSTALANDO DEMONIO DE MONITOREO AUTOMÁTICO")
    print("="*60)
    
    try:
        # 1. Crear script del demonio
        daemon_code = crear_script_daemon()
        
        with open(DEMON_SCRIPT_PATH, 'w') as f:
            f.write(daemon_code)
        
        # Dar permisos de ejecución
        os.chmod(DEMON_SCRIPT_PATH, 0o755)
        print(f"✅ Script demonio creado: {DEMON_SCRIPT_PATH}")
        
        # 2. Crear archivo de configuración por defecto
        default_config = {
            "alert_on_ban": True,
            "check_interval": 3,
            "email_alerts": True,
            "max_alerts_per_ip": 2,
            "notify_on_unban": False
        }
        
        with open(CONFIG_FILE, 'w') as f:
            json.dump(default_config, f, indent=4)
        print(f"✅ Configuración creada: {CONFIG_FILE}")
        
        # 3. Crear archivo de configuración de email si no existe
        if not os.path.exists(EMAIL_CONFIG_FILE):
            email_config = {
                "smtp_server": "smtp.gmail.com",
                "smtp_port": 465,
                "security_email": SECURITY_EMAIL or "",
                "smtp_user": SMTP_USER or "",
                "smtp_password": SMTP_PASSWORD or ""
            }
            
            with open(EMAIL_CONFIG_FILE, 'w') as f:
                json.dump(email_config, f, indent=4)
            print(f"✅ Configuración de email creada: {EMAIL_CONFIG_FILE}")
        else:
            print(f"✅ Configuración de email ya existe: {EMAIL_CONFIG_FILE}")
        
        # 4. Crear archivo de servicio systemd CORREGIDO
        service_content = f"""[Unit]
Description=SSH Security Monitor Daemon
After=network.target ssh.service fail2ban.service
Requires=fail2ban.service

[Service]
Type=simple
User=root
ExecStart={DEMON_SCRIPT_PATH}  # ← ¡CORREGIDO! Usa el script Python directamente
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ssh-security-monitor

# Configuración de seguridad básica
PrivateTmp=true
NoNewPrivileges=true
ProtectSystem=strict

[Install]
WantedBy=multi-user.target
"""
        
        with open(SERVICE_FILE, 'w') as f:
            f.write(service_content)
        print(f"✅ Archivo de servicio creado: {SERVICE_FILE}")
        
        # 5. Recargar systemd
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        print("✅ Systemd recargado")
        
        # 6. Habilitar e iniciar
        subprocess.run(["systemctl", "enable", SERVICE_NAME], check=True)
        print("✅ Servicio habilitado para inicio automático")
        
        subprocess.run(["systemctl", "start", SERVICE_NAME], check=True)
        print("✅ Servicio iniciado")
        
        # 7. Verificar
        time.sleep(3)  # Dar más tiempo para iniciar
        result = subprocess.run(["systemctl", "is-active", SERVICE_NAME], 
                              capture_output=True, text=True)
        
        if result.returncode == 0:
            print("\n" + "="*60)
            print("✅ DEMONIO INSTALADO Y ACTIVADO CORRECTAMENTE")
            print("="*60)
            print(f"📊 Estado: {result.stdout.strip()}")
            print(f"📝 Ver logs en tiempo real:")
            print(f"   sudo journalctl -u {SERVICE_NAME} -f")
            print(f"📋 Ver últimos logs:")
            print(f"   sudo journalctl -u {SERVICE_NAME} -n 50")
            print(f"⏹️  Detener demonio:")
            print(f"   sudo systemctl stop {SERVICE_NAME}")
            print(f"🔧 Reiniciar demonio:")
            print(f"   sudo systemctl restart {SERVICE_NAME}")
            print(f"📄 Ver configuración:")
            print(f"   cat {CONFIG_FILE}")
            print("="*60)
            return True
          
        else:
            print(f"❌ Error activando servicio: {result.stderr}")
            print(f"🔧 Para diagnosticar, ejecuta:")
            print(f"   sudo journalctl -u {SERVICE_NAME} -n 30 --no-pager")
            print("-"*60)
            return False
            
    except subprocess.CalledProcessError as e:
        print(f"❌ Error en comando systemd: {e}")
        print(f"🔧 Verifica systemd: systemctl status {SERVICE_NAME}")
        return False
    except Exception as e:
        print(f"❌ Error instalando demonio: {e}")
        import traceback
        traceback.print_exc()
        return False
    
    return True

def gestionar_daemon():
    """Menú completo para gestionar el demonio"""
    while True:
        limpiar_terminal()
        demonio_activo = verificar_demonio_activo()
        demonio_instalado = verificar_demonio_instalado_completo()
        
        print("\n" + "-"*55)
        print("🔧 GESTIÓN DEL DEMONIO DE MONITOREO")
        print("="*60)
        print(f"Estado instalación: {'✅ COMPLETO' if demonio_instalado else '❌ INCOMPLETO'}")
        print(f"Estado servicio: {'✅ ACTIVO' if demonio_activo else '❌ INACTIVO'}")
        print("")
        
        if demonio_instalado and not demonio_activo:
            print("⚠️  Demonio instalado pero inactivo. Puede ser un problema de configuración.")
            
        if demonio_instalado and demonio_activo:
            print("👁️  DEMONIO: ✅ INSTALADO Y ACTIVO")
            print("   • Monitoreo 24/7 en tiempo real")
            print("   • Alertas automáticas activadas")
            print("   • Corre independiente de terminales")
         
        if not demonio_instalado:
            print("👁️  DEMONIO: ❌ NO INSTALADO")
            print("   • Sin monitoreo automático")
            print("   • No hay alertas en tiempo real")
        
        print("\nOpciones disponibles:")
        print("1. Instalar/Activar demonio")
        print("2. Detener demonio")
        print("3. Reiniciar demonio")
        print("4. Ver estado completo")
        print("5. Ver logs en tiempo real (se abrirá nueva terminal)")
        print("6. Ver últimos 30 logs")
        print("7. Configurar opciones del demonio")
        print("8. Configurar email para alertas")
        print("9. Desinstalar completamente")
        print("10. Volver al menú principal")
        
        opcion = input("\n👉 Selecciona opción (1-10): ").strip()
        
        if opcion == "1":
            if demonio_activo:
                print("✅ El demonio ya está activo")
            else:
                if instalar_daemon():
                    print("✅ Demonio activado exitosamente")
                else:
                    print("❌ Error activando demonio")
                    print("")
                    print("💡SE ACONSEJA REINICIAR EL DEMONIO, OPCION (3). LUEGO VUELEVE A PROBAR💡")
        
        elif opcion == "2":
            if not demonio_activo:
                print("⚠️ El demonio ya está detenido")
            else:
                subprocess.run(["systemctl", "stop", SERVICE_NAME])
                print("✅ Demonio detenido")
        
        elif opcion == "3":
            subprocess.run(["systemctl", "restart", SERVICE_NAME])
            print("✅ Demonio reiniciado")
        
        elif opcion == "4":
            subprocess.run(["systemctl", "status", SERVICE_NAME, "--no-pager"])
        
        elif opcion == "5":
            print("📋 Abriendo visualizador de logs en tiempo real...")
            print("Presiona Ctrl+C en esa terminal para salir")
            # Intentar abrir en nueva terminal si disponible
            terminals = ["gnome-terminal", "xterm", "konsole", "terminator"]
            for term in terminals:
                if shutil.which(term):
                    subprocess.Popen([term, "-e", f"sudo journalctl -u {SERVICE_NAME} -f"])
                    break
            else:
                print("⚠️ No se encontró terminal gráfica. Usa:")
                print(f"   sudo journalctl -u {SERVICE_NAME} -f")
        
        elif opcion == "6":
            subprocess.run(["journalctl", "-u", SERVICE_NAME, "-n", "30", "--no-pager"])
        
        elif opcion == "7":
            configurar_daemon()
        
        elif opcion == "8":
            configurar_email()
        
        elif opcion == "9":
            confirm = input("⚠️ ¿Desinstalar completamente el demonio? (s/N): ").lower()
            if confirm == 's':
                print("🗑️  Desinstalando demonio...")
                subprocess.run(["systemctl", "stop", SERVICE_NAME], 
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["systemctl", "disable", SERVICE_NAME], 
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                
                # Eliminar archivos
                for file_path in [SERVICE_FILE, DEMON_SCRIPT_PATH, CONFIG_FILE, EMAIL_CONFIG_FILE]:
                    if os.path.exists(file_path):
                        os.remove(file_path)
                        print(f"✅ Eliminado: {file_path}")
                
                subprocess.run(["systemctl", "daemon-reload"])
                print("✅ Demonio desinstalado completamente")
        
        elif opcion == "10":
            break
        
        else:
            print("❌ Opción inválida")
        
        input("\nPresiona Enter para continuar...")

def configurar_daemon():
    """Configura opciones del demonio"""
    if not os.path.exists(CONFIG_FILE):
        limpiar_terminal()
        print("❌ Primero debes instalar el demonio")
        return
    
    try:
        with open(CONFIG_FILE, 'r') as f:
            config = json.load(f)
        
        print("\n" + "="*60)
        print("⚙️  CONFIGURACIÓN DEL DEMONIO")
        print("="*60)
        
        while True:
            limpiar_terminal()
            print("\nConfiguración actual:")
            for key, value in config.items():
                print(f"  {key}: {value}")
            
            print("\n¿Qué deseas cambiar?")
            print("1. Intervalo de chequeo (segundos)")
            print("2. Activar/desactivar alertas por email")
            print("3. Máximo de alertas por IP")
            print("4. Activar/desactivar alertas al banear")
            print("5. Activar/desactivar notificaciones al desbloquear")
            print("6. Guardar y salir")
            print("7. Salir sin guardar")
            
            opt = input("\nOpción (1-7): ").strip()
            
            if opt == "1":
                try:
                    interval = int(input("Nuevo intervalo (segundos, 1-60): "))
                    if 1 <= interval <= 60:
                        config["check_interval"] = interval
                        print(f"✅ Intervalo cambiado a {interval}s")
                    else:
                        print("❌ Intervalo debe estar entre 1 y 60 segundos")
                except ValueError:
                    print("❌ Ingresa un número válido")
            
            elif opt == "2":
                config["email_alerts"] = not config.get("email_alerts", True)
                estado = "activadas" if config["email_alerts"] else "desactivadas"
                print(f"✅ Alertas por email {estado}")
            
            elif opt == "3":
                try:
                    max_alerts = int(input("Máximo alertas por IP (1-10): "))
                    if 1 <= max_alerts <= 10:
                        config["max_alerts_per_ip"] = max_alerts
                        print(f"✅ Máximo cambiado a {max_alerts}")
                    else:
                        print("❌ Debe estar entre 1 y 10")
                except ValueError:
                    print("❌ Ingresa un número válido")
            
            elif opt == "4":
                config["alert_on_ban"] = not config.get("alert_on_ban", True)
                estado = "activadas" if config["alert_on_ban"] else "desactivadas"
                print(f"✅ Alertas al banear {estado}")
            
            elif opt == "5":
                config["notify_on_unban"] = not config.get("notify_on_unban", False)
                estado = "activadas" if config["notify_on_unban"] else "desactivadas"
                print(f"✅ Notificaciones al desbloquear {estado}")
            
            elif opt == "6":
                with open(CONFIG_FILE, 'w') as f:
                    json.dump(config, f, indent=4)
                print("✅ Configuración guardada")
                
                # Reiniciar demonio si está activo para aplicar cambios
                if verificar_demonio_activo():
                    subprocess.run(["systemctl", "restart", SERVICE_NAME])
                    print("✅ Demonio reiniciado para aplicar cambios")
                break
            
            elif opt == "7":
                print("⚠️ Cambios descartados")
                break
        
    except Exception as e:
        print(f"❌ Error cargando configuración: {e}")

def configurar_email():
    """Configura el email para alertas"""
    print("\n" + "="*60)
    print("📧 CONFIGURACIÓN DE EMAIL PARA ALERTAS")
    print("="*60)
    
    email_config = {}
    
    if os.path.exists(EMAIL_CONFIG_FILE):
        try:
            with open(EMAIL_CONFIG_FILE, 'r') as f:
                email_config = json.load(f)
            print("✅ Configuración actual cargada")
        except:
            print("⚠️ No se pudo cargar configuración existente")
            
    while True:
     limpiar_terminal()
    print("\nConfiguración actual:")
    for key, value in email_config.items():
        if "password" in key.lower():
            print(f"  {key}: {'*' * len(value) if value else 'No configurado'}")
        else:
            print(f"  {key}: {value or 'No configurado'}")
    
    print("\nIngresa los datos de configuración (deja vacío para mantener actual):")
    
    security_email = input("Email destino para alertas (ej: admin@empresa.com): ").strip()
    smtp_user = input("Usuario SMTP (ej: tuemail@gmail.com): ").strip()
    smtp_password = input("Contraseña/App Password SMTP: ").strip()
    smtp_server = input(f"Servidor SMTP [{email_config.get('smtp_server', 'smtp.gmail.com')}]: ").strip()
    smtp_port = input(f"Puerto SMTP [{email_config.get('smtp_port', '465')}]: ").strip()
    
    # Actualizar solo los campos que tengan valor
    if security_email:
        email_config["security_email"] = security_email
    if smtp_user:
        email_config["smtp_user"] = smtp_user
    if smtp_password:
        email_config["smtp_password"] = smtp_password
    if smtp_server:
        email_config["smtp_server"] = smtp_server
    if smtp_port:
        email_config["smtp_port"] = int(smtp_port) if smtp_port.isdigit() else 465
    
    # Asegurar valores por defecto
    if "smtp_server" not in email_config:
        email_config["smtp_server"] = "smtp.gmail.com"
    if "smtp_port" not in email_config:
        email_config["smtp_port"] = 465
    
    try:
        with open(EMAIL_CONFIG_FILE, 'w') as f:
            json.dump(email_config, f, indent=4)
        
        print(f"\n✅ Configuración de email guardada en: {EMAIL_CONFIG_FILE}")
        print("\n📋 Resumen:")
        print(f"   • Email destino: {email_config.get('security_email', 'No configurado')}")
        print(f"   • Usuario SMTP: {email_config.get('smtp_user', 'No configurado')}")
        print(f"   • Servidor: {email_config.get('smtp_server')}:{email_config.get('smtp_port')}")
        
        # Test de configuración si hay datos
        if all([email_config.get('security_email'), email_config.get('smtp_user'), email_config.get('smtp_password')]):
            print("\n⚠️  IMPORTANTE para Gmail/Google:")
            print("   • Si usas Gmail, necesitas una 'App Password'")
            print("   • Ve a: https://myaccount.google.com/apppasswords")
            print("   • Genera una contraseña de aplicación")
            print("   • Úsala en lugar de tu contraseña normal")
    
    except Exception as e:
        print(f"❌ Error guardando configuración: {e}")

# ================= MENÚS INTERACTIVOS =================

def ban_management_menu():
    """Menú para gestionar bloqueos/desbloqueos"""
    print("\n" + "="*60)
    print("🔐 GESTIÓN DE BLOQUEOS DE IP")
    print("="*60)
    
    actions_taken = []
    
    while True:
        limpiar_terminal()
        # Mostrar IPs actualmente bloqueadas
        banned_ips = get_currently_banned_ips()
        
        if banned_ips:
            print(f"\n📋 IPs actualmente bloqueadas ({len(banned_ips)}):")
            print("-" * 40)
            for i, ip in enumerate(banned_ips, 1):
                print(f"{i}. {ip}")
        else:
            print("\n✅ No hay IPs bloqueadas actualmente")
        
        print("\n" + "-" * 40)
        print("Opciones:")
        print("1. Desbloquear una IP específica")
        print("2. Desbloquear todas las IPs")
        print("3. Bloquear una nueva IP")
        print("4. Ver todas las IPs bloqueadas")
        print("5. Volver al menú principal")
        
        choice = input("\n👉 Selecciona una opción (1-5): ").strip()
        
        if choice == "1":
            # Desbloquear IP específica
            if not banned_ips:
                print("❌ No hay IPs bloqueadas para desbloquear")
                continue
                
            try:
                ip_num = int(input(f"Número de la IP a desbloquear (1-{len(banned_ips)}): "))
                if 1 <= ip_num <= len(banned_ips):
                    ip_to_unban = banned_ips[ip_num-1]
                    if unban_ip(ip_to_unban):
                        actions_taken.append(f"Desbloqueado: {ip_to_unban}")
                else:
                    print("❌ Número fuera de rango")
            except ValueError:
                print("❌ Ingresa un número válido")
        
        elif choice == "2":
            # Desbloquear todas
            if not banned_ips:
                print("✅ No hay IPs para desbloquear")
                continue
                
            confirm = input("⚠️ ¿Desbloquear TODAS las IPs? (s/N): ").lower()
            if confirm == 's':
                for ip in banned_ips:
                    if unban_ip(ip):
                        actions_taken.append(f"Desbloqueado: {ip}")
                print("✅ Todas las IPs han sido desbloqueadas")
        
        elif choice == "3":
            # Bloquear nueva IP
            new_ip = input("Ingresa la IP a bloquear (ej: 192.168.1.100): ").strip()
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', new_ip):
                if ban_ip(new_ip):
                    actions_taken.append(f"Bloqueado: {new_ip}")
            else:
                print("❌ Formato de IP inválido")
        
        elif choice == "4":
            # Ver IPs bloqueadas (ya se muestra arriba)
            continue
        
        elif choice == "5":
            # Volver
            print("↩️ Volviendo al menú principal...")
            break
        
        else:
            print("❌ Opción no válida")
            input("\nPresiona Enter para continuar...")
        
        # Preguntar si continuar
        if input("\n¿Continuar con gestión de bloqueos? (s/N): ").lower() != 's':
            break
    
    return actions_taken

def interactive_security_console():
    """Consola interactiva para gestionar conexiones"""
    print("\n" + "="*60)
    print("🖥️  CONSOLA DE SEGURIDAD INTERACTIVA")
    print("="*60)
    
    actions_taken = []
    
    while True:
        limpiar_terminal()
        print("\nOpciones principales:")
        print("1. Gestionar conexiones activas")
        print("2. Gestionar bloqueos de IPs")
        print("3. Ver reporte completo actual")
        print("4. Salir y continuar")
        
        main_choice = input("\n👉 Selecciona una opción (1-4): ").strip()
        
        if main_choice == "1":
            # Gestionar conexiones activas
            active_connections = get_active_ssh_connections()
            
            if not active_connections:
                print("\n✅ No hay conexiones SSH activas en este momento.")
                continue
            
            print(f"\n🔍 Conexiones SSH activas detectadas: {len(active_connections)}")
            print("-" * 60)
            
            for i, conn in enumerate(active_connections, 1):
                print(f"\n{i}. IP: {conn['ip']}")
                print(f"   Usuario: {conn['user']}")
                print(f"   PID: {conn['pid']}")
                print(f"   Tiempo de conexión: {conn['connection_time']}")
                print(f"   Detectada: {conn['timestamp']}")
            
            print("\n" + "-" * 60)
            print("Acciones disponibles:")
            print("a. Bloquear y expulsar una IP específica")
            print("b. Bloquear todas las IPs activas")
            print("c. Solo expulsar (desconectar) sin bloquear")
            print("d. Volver al menú principal")
            
            sub_choice = input("\n👉 Selecciona una opción (a-d): ").strip().lower()
            
            if sub_choice == "a":
                try:
                    ip_num = int(input("Número de la IP a bloquear (ej: 1, 2, 3): "))
                    if 1 <= ip_num <= len(active_connections):
                        ip_to_ban = active_connections[ip_num-1]['ip']
                        
                        # Primero desconectar
                        if disconnect_user(ip_to_ban):
                            actions_taken.append(f"Desconectado: {ip_to_ban}")
                        
                        # Luego bloquear
                        if ban_ip(ip_to_ban):
                            actions_taken.append(f"Bloqueado: {ip_to_ban}")
                        
                        print(f"\n✅ Acciones completadas para {ip_to_ban}")
                    else:
                        print("❌ Número inválido")
                except ValueError:
                    print("❌ Ingresa un número válido")
            
            elif sub_choice == "b":
                confirm = input("⚠️ ¿Bloquear TODAS las IPs activas? (s/N): ").lower()
                if confirm == 's':
                    for conn in active_connections:
                        ip = conn['ip']
                        disconnect_user(ip)
                        ban_ip(ip)
                        actions_taken.append(f"Bloqueado/Desconectado: {ip}")
                    print("✅ Todas las IPs han sido bloqueadas")
            
            elif sub_choice == "c":
                try:
                    ip_num = int(input("Número de la IP a expulsar (ej: 1, 2, 3): "))
                    if 1 <= ip_num <= len(active_connections):
                        ip_to_disconnect = active_connections[ip_num-1]['ip']
                        if disconnect_user(ip_to_disconnect):
                            actions_taken.append(f"Desconectado: {ip_to_disconnect}")
                            print(f"✅ Usuario desconectado de {ip_to_disconnect}")
                except ValueError:
                    print("❌ Ingresa un número válido")
            
            elif sub_choice == "d":
                continue
        
        elif main_choice == "2":
            # Gestionar bloqueos
            ban_actions = ban_management_menu()
            actions_taken.extend(ban_actions)
        
        elif main_choice == "3":
            # Ver reporte actual
            intrusions = parse_intrusions()
            active_connections = get_active_ssh_connections()
            banned_ips = get_currently_banned_ips()
            
            print(f"\n🔍 Recolectando datos para reporte...")
            print(f"   IPs en historial: {len(intrusions)}")
            print(f"   IPs bloqueadas actualmente: {len(banned_ips)}")
            print(f"   Conexiones activas: {len(active_connections)}")
            
            report = generate_report(intrusions, active_connections, actions_taken, banned_ips)
            if report:
                print(f"\n📄 Reporte generado: {report}")
                
                # Preguntar si mostrar contenido
                mostrar = input("\n¿Mostrar contenido del reporte? (s/N): ").lower()
                if mostrar == 's':
                    with open(report, 'r') as f:
                        print("\n" + "="*60)
                        print(f.read())
                        print("="*60)
                
                # Preguntar si enviar por email
                enviar_email = input("\n📧 ¿Enviar este reporte por email? (s/N): ").lower()
                if enviar_email == 's':
                    if send_email(report, "(Reporte manual)"):
                        print("🎉 ¡Reporte enviado exitosamente por email!")
                    else:
                        print("⚠️ No se pudo enviar el reporte por email")
            else:
                print("📄 No hay datos suficientes para generar reporte")
        
        elif main_choice == "4":
            print("↩️ Saliendo de la consola interactiva...")
            break
        
        else:
            print("❌ Opción no válida")
        input("\nPresiona Enter para continuar...")
    return actions_taken

def menu_principal():
    """Menú principal del programa"""
    while True:
        limpiar_terminal()
        # Mostrar estado del demonio
        demonio_activo = verificar_demonio_activo()
        demonio_instalado = verificar_demonio_instalado_completo()
        
        print("""
╔═══════════════════════════════════════════╗
║           SSH SENTINEL v1.0               ║  
║     Sistema de Monitoreo 24/7 SSH         ║
╚═══════════════════════════════════════════╝
""")
        print("")
        print("="*55)
        print("\n📊 OPCIONES PRINCIPALES:")
        print("1. Modo Interactivo (configuración y reportes manuales)")
        print("2. Gestionar Demonio de Monitoreo Automático")
        print("3. Escaneo rápido del sistema")
        print("4. Ver reporte de seguridad actual")
        print("5. Salir del programa")
        
        opcion = input("\n👉 Selecciona opción (1-5): ").strip()
        
        if opcion == "1":
            limpiar_terminal()
            print("\n" + "="*60)
            print("🖥️  MODO INTERACTIVO")
            print("="*60)
            actions = interactive_security_console()
            
            # Preguntar si enviar reporte
            if actions:
                send = input("\n📧 ¿Enviar reporte de acciones por email? (s/N): ").lower()
                if send == 's':
                    limpiar_terminal()
                    intrusions = parse_intrusions()
                    active = get_active_ssh_connections()
                    banned = get_currently_banned_ips()
                    report = generate_report(intrusions, active, actions, banned)
                    if report:
                        if send_email(report, "(Acciones manuales)"):
                            print("¡Reporte enviado!")
                        else:
                            print("⚠️ El reporte se guardó pero no se pudo enviar por email")
        
        elif opcion == "2":
            limpiar_terminal()
            gestionar_daemon()
        
        elif opcion == "3":
            limpiar_terminal()
            print("\n🔍 Escaneo rápido del sistema...")
            print("-" * 40)
            
            # IPs en historial
            intrusions = parse_intrusions()
            print(f"📋 IPs en historial de intrusiones: {len(intrusions)}")
            if intrusions:
                for ip, count in list(intrusions.items())[:5]:
                    print(f"   • {ip} (intentos: {count})")
                if len(intrusions) > 5:
                    print(f"   ... y {len(intrusions) - 5} más")
            
            # IPs actualmente bloqueadas
            banned = get_currently_banned_ips()
            print(f"\n🔒 IPs actualmente bloqueadas: {len(banned)}")
            if banned:
                for ip in banned[:5]:
                    print(f"   • {ip}")
                if len(banned) > 5:
                    print(f"   ... y {len(banned) - 5} más")
            else:
                print("   • No hay IPs bloqueadas actualmente")
            
            # Conexiones activas
            active = get_active_ssh_connections()
            print(f"\n📡 Conexiones SSH activas: {len(active)}")
            if active:
                for conn in active[:3]:
                    print(f"   • {conn['ip']} ({conn['user']}) - {conn['connection_time']}")
                if len(active) > 3:
                    print(f"   ... y {len(active) - 3} más")
            else:
                print("   • No hay conexiones activas")
            
            # Verificar estado de fail2ban
            print(f"\n🔧 Estado de Fail2ban:")
            try:
                result = subprocess.run(["fail2ban-client", "status", "sshd"],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                if result.returncode == 0:
                    lines = result.stdout.split('\n')
                    for line in lines[:3]:
                        if line.strip():
                            print(f"   • {line.strip()}")
            except:
                print("   • No se pudo verificar estado de Fail2ban")
            
            print("-" * 40)
            input("\nPresiona Enter para continuar...")
        
        elif opcion == "4":
            limpiar_terminal()
            print("\n📄 Generando reporte completo...")
            intrusions = parse_intrusions()
            banned = get_currently_banned_ips()
            active = get_active_ssh_connections()
            report = generate_report(intrusions, active, [], banned)
            
            if report:
                print(f"\n✅ Reporte generado: {report}")
                
                # Mostrar contenido
                with open(report, 'r') as f:
                    print("\n" + "="*60)
                    content = f.read()
                    print(content)
                    print("="*60)
                
                # Preguntar si enviar por email
                if intrusions or banned or active:
                    send = input("\n📧 ¿Enviar este reporte por email? (s/N): ").lower()
                    if send == 's':
                        if send_email(report, "(Reporte manual)"):
                            print("¡Reporte enviado exitosamente por email!")
                        else:
                            print("⚠️ No se pudo enviar el reporte por email")
                else:
                    print("ℹ️ No hay datos significativos para enviar por email")
            else:
                print("📄 No hay datos para generar reporte")
                input("\nPresiona Enter para continuar...")
        elif opcion == "4":
            limpiar_terminal()
            print("\n📄 Generando reporte completo...")
            intrusions = parse_intrusions()
            banned = get_currently_banned_ips()
            active = get_active_ssh_connections()
            report = generate_report(intrusions, active, [], banned)
            
            if report:
                print(f"\n✅ Reporte generado: {report}")
                
                # Mostrar contenido
                with open(report, 'r') as f:
                    print("\n" + "="*60)
                    content = f.read()
                    print(content)
                    print("="*60)
                
                # Preguntar si enviar por email
                if intrusions or banned or active:
                    send = input("\n📧 ¿Enviar este reporte por email? (s/N): ").lower()
                    if send == 's':
                        if send_email(report, "(Reporte manual)"):
                            print("¡Reporte enviado exitosamente por email!")
                        else:
                            print("⚠️ No se pudo enviar el reporte por email")
                else:
                    print("ℹ️ No hay datos significativos para enviar por email")
            else:
                print("📄 No hay datos para generar reporte")
                input("\nPresiona Enter para continuar...")  # Esto está BIEN aquí
            
        elif opcion == "5":
            limpiar_terminal()
            
            # Mostrar recordatorio si el demonio está activo
            if verificar_demonio_activo():
                print("\nRECUERDA: El demonio de monitoreo sigue activo")
                print(f"   Para detenerlo: sudo systemctl stop {SERVICE_NAME}")
                print(f"   Para ver logs: sudo journalctl -u {SERVICE_NAME} -f")
                print("="*60)
            
            print("\nCerrando programa...")
            
            # Esperar 5 segundos silenciosamente
            time.sleep(5)
            
            limpiar_terminal()  # Refresca la pantalla completa
            
            break
        
        else:
            print("❌ Opción inválida")
            input("\nPresiona Enter para continuar...")

def main():

    # Verificar root
    check_root()
    
    # Verificar si el demonio realmente está instalado
    demonio_instalado = verificar_demonio_instalado_completo()
    demonio_activo = verificar_demonio_activo()
    
    if demonio_instalado:
        print(f"👁️  Demonio detectado: {'✅ ACTIVO' if demonio_activo else '❌ INACTIVO'}")
    else:
        print("👁️  Demonio no instalado o instalación incompleta")
    
    # Configuración inicial obligatoria
    print("\n⚙️  Configuración inicial del sistema...")
    ensure_ssh()

    if not shutil.which("fail2ban-client"):
        print("🔧 Instalando fail2ban...")
        install_fail2ban()

    configure_fail2ban()
    start_fail2ban()
    verify_jail()
    
    print("\n✅ Configuración inicial completada")
    
    # Mostrar IPs bloqueadas actualmente
    banned = get_currently_banned_ips()
    if banned:
        print(f"🔒 IPs actualmente bloqueadas: {len(banned)}")
        for ip in banned[:3]:
            print(f"   • {ip}")
        if len(banned) > 3:
            print(f"   ... y {len(banned) - 3} más")
    
    # Preguntar si instalar demonio si no está
    if not demonio_instalado:
        print("\n" + "="*60)
        print("💡 MONITOREO AUTOMÁTICO DISPONIBLE")
        print("="*60)
        print("¿Deseas instalar el demonio de monitoreo automático?")
        print("• Detecta intrusiones en tiempo real")
        print("• Envía alertas automáticas por email")
        print("• Corre 24/7 independiente de terminales")
        print("• Se auto-reinicia si falla")
        
        instalar = input("\n¿Instalar demonio de monitoreo? (S/n): ").strip().lower()
        if instalar in ['', 's', 'si', 'y', 'yes']:
            instalar_daemon()
        else:
            print("⚠️  Demonio no instalado. Puedes instalarlo luego desde el menú.")
    
    # Ejecutar menú principal
    menu_principal()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️ Programa interrumpido por el usuario")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error fatal: {e}")
        import traceback
        traceback.print_exc()
        logging.error(f"Error fatal: {e}")
        sys.exit(1)
