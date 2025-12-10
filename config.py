#Modulo de configurecion global del sistema. 
#Define rutas, constantes y configuracuobes de la aplicacion.

import os
from datetime import datetime

#Configuracion de rutas 

BASE_DIR = os .path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, 'data')
REPORTS_DIR = os.path.join(BASE_DIR, 'reports')
LOGS_DIR = os.path.join(BASE_DIR, 'logs')

#Crear directorios si no existen

for directory in [DATA_DIR, REPORTS_DIR, LOGS_DIR]:
    os.makedirs(directory, exist_ok=True)

DB_FILE = os.path.join(DATA_DIR, 'scanner.db')
CVE_DB_FILE = os.path.join(DATA_DIR, 'vulnerabilidades.db')
VULNERABILIDADES_JSON = os.path.join(DATA_DIR, 'vulnerabilidades.json')

#Configuracion de FLASK

FLASK_DEBUG = True
FLASK_HOST = '0.0.0.0'
FLASK_PORT = 5000
SECRET_KEY = '12345678'

#Configuracion de escaneo

#Puertos comunesa a escanear (rango para demo: 5-10 minutos)

COMMON_PORTS = [
    #Servicios Web
    80 , 8080, 8000, 3000, 5000, 9000,
    #SSH/TELNET
    22, 23,
    #DNS
    53,
    #SMTP/POP3/IMAP
    25, 110, 143, 587, 993,
    #HTTP/HTTPS
    443, 8443,
    #FTP
    21, 2121,
    #Bases de datos
    3306, 5432, 27017, 6379, 1433,
    #RDP
    3389,
    #NetBios/SMB
    139, 445, 
    #SNMP
    161, 162,
    #VNC
    5900, 5901,
    #otros servicios
    111, 135, 137, 138, 389, 636, 8888
]

#Convertir a string para nmap
PORTS_STRING = ','.join(map(str, COMMON_PORTS))

#Argumentos de escaneo optimizados
NMAP_ARGS = '-sV -sC -O -Pn --script vuln'

#Timeout para escaneo
SCAN_TIMEOUT = 600 

#NIVELES DE SEGURIDAD

SEVERITY_LEVELS = {
    'CRITICA' : {'valor': 4, 'color': '#dc2626', 'emoji': '🔴'},
    'ALTA' : {'valor': 3, 'color': '#f97316', 'emoji': '🟠'},
    'MEDIA' : {'valor': 2, 'color': '#eab308', 'emoji': '🟡'},
    'BAJA' : {'valor': 1, 'color': '#3b82f6', 'emoji': '🔵'},
    'INFORMATIVA' : {'valor': 0, 'color': '#6b7280', 'emoji': '⚪'}
}

#SERVICIO COMUNES Y SUS VULNERABILIDADES
COMMON_SERVICES = {
    'ssh': {
        'puerto': 22,
        'severidad_base': 'MEDIA',
        'vulnerabilidades': [
            'SSH versiones antiguas pueden permitir downgrade attacks',
            'Brute force password attacks posibles',
            'Asegurar clave pública configurada correctamente'
        ]
    },
    'http': {
        'puerto': 80,
        'severidad_base': 'ALTA',
        'vulnerabilidades': [
            'HTTP sin encriptación - datos expuestos en tránsito',
            'Posible exposición de información sensible',
            'Susceptible a ataques MITM (Man in the Middle)',
            'Usar HTTPS (Puerto 443) en su lugar'
        ]
    },
    'https': {
        'puerto': 443,
        'severidad_base': 'BAJA',
        'vulnerabilidades': [
            'Verificar certificado SSL/TLS válido',
            'Comprobar criptografía actualizada',
            'Revisar vulnerabilidades de TLS'
        ]
    },
    'ftp': {
        'puerto': 21,
        'severidad_base': 'CRITICA',
        'vulnerabilidades': [
            'FTP transmite credenciales sin encriptación',
            'Altamente vulnerable a interceptación',
            'Usar SFTP o SCP en su lugar',
            'Deshabilitar FTP completamente'
        ]
    },
    'telnet': {
        'puerto': 23,
        'severidad_base': 'CRITICA',
        'vulnerabilidades': [
            'Telnet transmite todo sin encriptación',
            'Incluye credenciales de admin',
            'Reemplazar con SSH inmediatamente'
        ]
    },
    'smtp': {
        'puerto': 25,
        'severidad_base': 'MEDIA',
        'vulnerabilidades': [
            'Posible Open Relay para spam',
            'Configurar correctamente autenticación',
            'Implementar SPF, DKIM, DMARC'
        ]
    },
    'snmp': {
        'puerto': 161,
        'severidad_base': 'ALTA',
        'vulnerabilidades': [
            'SNMPv1/v2 sin encriptación',
            'Comunidades por defecto (public/private)',
            'Información de sistema expuesta',
            'Usar SNMPv3 con encriptación'
        ]
    },
    'mysql': {
        'puerto': 3306,
        'severidad_base': 'CRITICA',
        'vulnerabilidades': [
            'Base de datos expuesta en red',
            'Acceso remoto no restringido',
            'Credenciales débiles posibles',
            'Requiere autenticación fuerte'
        ]
    },
    'postgresql': {
        'puerto': 5432,
        'severidad_base': 'CRITICA',
        'vulnerabilidades': [
            'PostgreSQL accesible remotamente',
            'Configurar pg_hba.conf correctamente',
            'Usar credenciales fuertes'
        ]
    },
    'rdp': {
        'puerto': 3389,
        'severidad_base': 'ALTA',
        'vulnerabilidades': [
            'RDP expuesto a internet es riesgo alto',
            'BlueKeep y otras vulnerabilidades conocidas',
            'Usar VPN y restringir acceso',
            'Actualizar Windows regularmente'
        ]
    },
    'netbios': {
        'puerto': 139,
        'severidad_base': 'ALTA',
        'vulnerabilidades': [
            'NetBIOS expone información del sistema',
            'Posibilidad de enumeración de recursos',
            'Deshabilitar si no es necesario',
            'Usar SMB v3 con encriptación'
        ]
    },
    'smb': {
        'puerto': 445,
        'severidad_base': 'ALTA',
        'vulnerabilidades': [
            'SMB versiones antiguas son críticas',
            'Ransomware y worms explotan SMB',
            'WannaCry, NotPetya afectaron sistemas',
            'Parchear inmediatamente'
        ]
    },
    'dns': {
        'puerto': 53,
        'severidad_base': 'MEDIA',
        'vulnerabilidades': [
            'DNS puede revelar información',
            'Posible DNS Spoofing',
            'Implementar DNSSEC',
            'Restringir zona transfers'
        ]
    },
    'mongodb': {
        'puerto': 27017,
        'severidad_base': 'CRITICA',
        'vulnerabilidades': [
            'MongoDB sin autenticación expuesto',
            'Acceso a datos sensibles',
            'Extracción masiva de información',
            'Requiere autenticación y encriptación'
        ]
    }
}

#RECOMENDACIONES GLOBALES

RECOMENDACIONES_GENERALES = [
    "1. Deshabilitar servicios innecesarios",
    "2. Cerrar puertos no utilizados por el firewall",
    "3. Mantener el sistema operativo actualizado", 
    "4. Usar contraseñas fuertes y autenticacion multifactor",
    "5. Implementar segmentacion de red (VLANS)",
    "6. Monitorear logs de seguridad regularmente",
    "7. Realizar escaneos de vulnerabilidades periodicamente",
    "8. Implementar IDS/IPS para deteccion de intrusiones",
    "9. Usar encriptacion para datos en transito y en reposo",
    "10. Mantener backups regulares y probar recuperacion"
]

#Configuracion de logging 

LOG_FORMAT = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
LOG_DATE_FORMAT = '%Y-%m-%d %H:%M%S'
LOG_LEVEL = 'INFO' #Debug, info, warning, error, critical

#Constantes de la aplicacion

APP_NAME = "Sistema de Deteccion de vulnerabilidades"
APP_VERSION = "2.0"
APP_AUTHOR = "CCC"
CREATED_DATE = "2025"

#Informacion para reportes

ORGANIZATION_NAME = "CHARCURITY"
DEPARTMENT = "SECURITY TI"