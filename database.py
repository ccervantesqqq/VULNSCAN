####Modulo de gestion de base de datos SQLite. 
##Maneja creacion de tablas, insercion y consulta de datos de escaneos

import sqlite3
import json
import logging
from datetime import datetime
from config import DB_FILE, COMMON_SERVICES

logger = logging.getLogger(__name__)

class DatabaseManager:
    #Gestor de base de datos para escaneos y vulnerabilidades#

    def __init__(self, db_file=DB_FILE):
        """Inicializando el gestor de datos."""
        self.db_file = db_file
        self._init_db()

    def _get_connection(self):
        """Obtiene conexion a la base de datos."""
        try:
            conn = sqlite3.connect(self.db_file)
            conn.row_factory =sqlite3.Row
            return conn
        except sqlite3.Error as e:
            logger.error(f"Error conectando a BD: {e}")
            raise

    def _init_db(self):
        """Inicializando la basde de datos con las tablas necesarias."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            #Tabla de escaneos
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS escaneos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT NOT NULL,
                    fecha_inicio TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    fecha_fin TIMESTAMP,
                    duracion_segundos INTEGER,
                    estado TEXT DEFAULT 'en_proceso',
                    total_puertos INTEGER DEFAULT 0,
                    puertos_abiertos INTEGER DEFAULT 0,
                    vulnerabilidades_totales INTEGER DEFAULT 0,
                    severidad_max TEXT  
            )
        ''')
            cursor.execute('PRAGMA table_info(escaneos)')
            cols = [row[1] for row in cursor.fetchall()]
            if 'tipo' not in cols:
                cursor.execute('ALTER TABLE escaneos ADD COLUMN tipo TEXT')
            
            #Tabla de resultados(puertos detectados)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS resultados (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    escaneo_id INTEGER NOT NULL,
                    host TEXT NOT NULL,
                    puerto INTEGER NOT NULL,
                    estado TEXT NOT NULL,
                    protocolo TEXT,
                    servicio TEXT,
                    version TEXT,
                    os_detected TEXT,
                    FOREIGN KEY(escaneo_id)REFERENCES escaneos(id)
                    UNIQUE(escaneo_id, puerto)
            )
            ''')

            #Tabla de vulnerabilidades detectadas
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS vulnerabilidades (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    resultado_id INTEGER NOT NULL,
                    puerto INTEGER NOT NULL,
                    servicio TEXT,
                    cve TEXT,
                    titulo TEXT,
                    severidad TEXT,
                    descripcion TEXT,
                    recomendacion TEXT,
                    fecha_deteccion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(resultado_id) REFERENCES resultados(id)
            )
        ''')
            
            #Tabla de comparativas(para historial)
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS historico (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    escaneo_id INTEGER NOT NULL,
                    puerto INTEGER,
                    cambio TEXT,
                    fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(escaneo_id) REFERENCES escaneos(id)
            )
        ''')
            
            # Tabla de usuarios
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL
                )
            ''')
            
            # Crear usuario admin por defecto si no existe
            cursor.execute('SELECT count(*) FROM users')
            if cursor.fetchone()[0] == 0:
                # Password: admin (hash simple para MVP, en prod usar werkzeug.security)
                from werkzeug.security import generate_password_hash
                cursor.execute('INSERT INTO users (username, password) VALUES (?, ?)', 
                             ('admin', generate_password_hash('admin')))
                logger.info("Usuario admin creado por defecto")
            
            conn.commit()
            logger.info("Base de datos inicializada correctamente")

        except sqlite3.Error as e:
            logger.error(f"Error inicializando BD: {e}")
            raise

        finally:
            conn.close()
    
    def guardar_escaneo(self, target, tipo='rapido'):
        """
        Guarda un nuevo escaneo en la BD
        Retorna el ID del escaneo.
        """
        try: 
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                INSERT INTO escaneos (target, estado, tipo)
                VALUES (?, ?, ?)
            ''', (target, 'en_proceso', tipo))

            conn.commit()
            escaneo_id = cursor.lastrowid
            logger.info(f"Escaneo creado: ID={escaneo_id}, Target={target}")
            return escaneo_id
        
        except sqlite3.Error as e:
            logger.error(f"Error guardando escaneo: {e}")
            raise

        finally:
            conn.close()

    def guardar_resultado(self, escaneo_id, host, puerto, estado,
                          protocolo=None, servicio= None, version=None):
        """Guarda un resultado de puerto escaneado"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                INSERT OR REPLACE INTO resultados
                (escaneo_id, host, puerto, estado, protocolo, servicio, version)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (escaneo_id, host, puerto, estado, protocolo, servicio, version))

            conn.commit()
            logger.debug(f"Resultado guardado: Puerto {puerto} - {estado}")

        except sqlite3.Error as e:
            logger.error(f"Error guardando resultado: {e}")
            raise

        finally:
            conn.close()

    def guardar_vulnerabilidad(self, resultado_id, puerto, servicio, 
                               cve, titulo, severidad, descripcion, recomendacion):
        """Guarda una vulnerabilidad detectada"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                INSERT INTO vulnerabilidades
                (resultado_id, puerto, servicio, cve, titulo, severidad,
                descripcion, recomendacion)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (resultado_id, puerto, servicio, cve, titulo, severidad, descripcion,
                  recomendacion))
            
            conn.commit()
            logger.info(f"Vulnerabilidad guardada: {titulo} ({severidad})")


        except sqlite3.Error as e: 
            logger.error(f"Error guardado vulnerabilidad: {e}")
            raise

        finally:
            conn.close()
            
    def finalizar_escaneo(self, escaneo_id, puertos_abiertos, 
                          vulnerabilidades_totales, severidad_max):
        """Finaliza un escaneo y actualiza sus estadísticas."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                UPDATE escaneos 
                SET estado = 'completado',
                    fecha_fin = CURRENT_TIMESTAMP,
                    puertos_abiertos = ?,
                    vulnerabilidades_totales = ?,
                    severidad_max = ?,
                    duracion_segundos = CAST(
                        (julianday(fecha_fin) - julianday(fecha_inicio)) * 86400 
                        AS INTEGER
                    )
                WHERE id = ?
            ''', (puertos_abiertos, vulnerabilidades_totales, severidad_max, escaneo_id))
            
            conn.commit()
            logger.info(f"Escaneo finalizado: ID={escaneo_id}")
        
        except sqlite3.Error as e:
            logger.error(f"Error finalizando escaneo: {e}")
            raise
        
        finally:
            conn.close()
    
    def obtener_escaneo(self, escaneo_id):
        """Obtiene información de un escaneo específico."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            cursor.execute('SELECT * FROM escaneos WHERE id = ?', (escaneo_id,))
            return dict(cursor.fetchone() or {})
        
        except sqlite3.Error as e:
            logger.error(f"Error obtenido escaneo: {e}")
            raise

        finally:
            conn.close()

    def obtener_resultados(self, escaneo_id):
        """Obtiene todos los resultados de un escaneo."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM resultados 
                WHERE escaneo_id = ? 
                ORDER BY puerto ASC
            ''', (escaneo_id,))
            
            return [dict(row) for row in cursor.fetchall()]
        
        except sqlite3.Error as e:
            logger.error(f"Error obteniendo resultados: {e}")
            raise
        
        finally:
            conn.close()
    
    def obtener_vulnerabilidades(self, escaneo_id):
        """Obtiene todas las vulnerabilidades."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                SELECT v.* FROM vulnerabilidades v
                JOIN resultados r ON v.resultado_id = r.id
                WHERE r.escaneo_id = ?
                ORDER BY
                    CASE v.severidad
                           WHEN 'CRITICA' THEN 4
                           WHEN 'ALTA' THEN 3
                           WHEN 'MEDIA' THEN 2
                           WHEN 'BAJA' THEN 1
                           ELSE 0
                        END DESC,
                        v.puerto ASC
            ''', (escaneo_id,))

            return [dict(row) for row in cursor.fetchall()]
        
        except sqlite3.Error as e:
            logger.error(f"Error obteniendo vulnerabilidades: {e}")
            raise

        finally:
            conn.close()
    
    def obtener_historial(self, limite=10):
        """Obtiene el historial de escaneos recientes."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                SELECT id, target, fecha_inicio, estado,
                        puertos_abiertos, vulnerabilidades_totales, severidad_max
                FROM escaneos
                ORDER BY fecha_inicio DESC
                LIMIT ?
            ''', (limite,))

            return [dict(row) for row in cursor.fetchall()]
        
        except sqlite3.Error as e:
            logger.error(f"Error obteniendo historial: {e}")
            raise

        finally:
            conn.close()
    
    def obtener_estadisticas(self):
        """Obtiene estadisticas generales del sistema."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()

            cursor.execute('''
                SELECT
                    COUNT(*) as total_escaneos,
                    SUM(puertos_abiertos) as total_puertos_abiertos,
                    SUM(vulnerabilidades_totales) as total_vulnerabilidades,
                    AVG(puertos_abiertos) as promedio_puertos
                FROM escaneos
                WHERE estado = 'completado'
            ''')

            result = cursor.fetchone()
            return dict(result) if result else {}
        
        except sqlite3.Error as e:
            logger.error(f"Error obteniendo estadiscticas: {e}")
            raise

        finally:
            conn.close()

    def get_user(self, user_id):
        """Obtiene un usuario por ID."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
            user = cursor.fetchone()
            return dict(user) if user else None
        finally:
            conn.close()

    def get_user_by_username(self, username):
        """Obtiene un usuario por username."""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
            user = cursor.fetchone()
            return dict(user) if user else None
        finally:
            conn.close()
