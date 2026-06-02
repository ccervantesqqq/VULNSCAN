"""
Aplicacion flask - interfaz web para el sistema de deteccion de vulnerabilidades.
Interaz moderna y responsiva para realizar escaneos y visualizar reportes
"""

from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, flash
import logging 
from datetime import datetime
import threading
import json
import os
import nmap
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import check_password_hash

from config import(
    SECRET_KEY, FLASK_HOST, FLASK_PORT, REPORTS_DIR,
    RECOMENDACIONES_GENERALES, PORTS_STRING
)
from database import DatabaseManager
from nmap_scanner import NmapScanner
from vulnerability_analyzer import VulnerabilityAnalyzer
from pdf_generator import PDFReportGenerator

#configuracion logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

#Inicializar Flask
app = Flask(__name__)
app.secret_key = SECRET_KEY

# Configurar Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

#Inicializar componentes
db_manager = DatabaseManager()
analyzer = VulnerabilityAnalyzer()
pdf_generator = PDFReportGenerator()

# Modelo de Usuario para Flask-Login
class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username

@login_manager.user_loader
def load_user(user_id):
    user_data = db_manager.get_user(user_id)
    if user_data:
        return User(user_data['id'], user_data['username'])
    return None

#Estado global de escaneos
escaneos_activos = {}

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user_data = db_manager.get_user_by_username(username)
        
        if user_data and check_password_hash(user_data['password'], password):
            user = User(user_data['id'], user_data['username'])
            login_user(user)
            logger.info(f"Usuario {username} logueado exitosamente")
            return redirect(url_for('index'))
        
        flash('Usuario o contraseña inválidos')
        logger.warning(f"Intento de login fallido para {username}")
        
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def index():
    """Pagina principal del dashboard"""
    try:
        historial = db_manager.obtener_historial(limite=5)
        estadisticas = db_manager.obtener_estadisticas()

        return render_template('index.html', 
            historial=historial,
            estadisticas=estadisticas)
    except Exception as e:
        logger.error(f"Error en página principal: {e}")
        return render_template('error.html', error=str(e)), 500
    
@app.route('/api/escanear', methods=['POST'])
@login_required
def iniciar_escaneo():
    """Inicia un nuevo escaneo de vulnerabilidades"""
    try:
        data = request.get_json()
        target = data.get('target', '').strip()
        tipo_escaneo = data.get('tipo', 'rapido') #rapido o completo

        #validar target
        if not target: 
            return jsonify({'error': 'target no proporcionado'}), 400
        
        scanner = NmapScanner()
        if not scanner.validar_target(target):
            return jsonify({'error': 'target inválido'}), 400
        
        escaneo_id = db_manager.guardar_escaneo(target, tipo_escaneo)

        #iniciar escaneo en thread separado
        thread = threading.Thread(
            target=ejecutar_escaneo,
            args=(escaneo_id, target, tipo_escaneo)
        )
        thread.daemon = True
        thread.start()

        escaneos_activos[escaneo_id] = {
            'estado' : 'en_proceso',
            'target' : target,
            'inicio' : datetime.now(),
            'tipo': tipo_escaneo
        }

        return jsonify({
            'success' : True,
            'escaneo_id' : escaneo_id,
            'message' : f'Escaneo iniciado para {target}'
        })
    except Exception as e:
        logger.error(f"Eror iniciando escaneo: {e}")
        return jsonify({'error': str(e)}), 500

import traceback

def ejecutar_escaneo(escaneo_id, target, tipo_escaneo):
    """Ejecuta el escaneo completo en background."""
    try:
        logger.info(f"Ejecutando escaneo {escaneo_id} para {target}")

        scanner = NmapScanner()

        # Realizar escaneo
        if tipo_escaneo == 'rapido':
            resultados = scanner.escaneo_rapido(target)
        else:
            resultados = scanner.escaneo_completo(target)

        # Guardar resultados en BD
        for resultado in resultados:
            db_manager.guardar_resultado(
                escaneo_id,
                target,
                resultado.get('puerto'),
                resultado.get('estado'),
                resultado.get('protocolo'),
                resultado.get('servicio'),
                resultado.get('version')
            )

        # Analizar vulnerabilidades
        analisis = analyzer.analizar_escaneo_completo(resultados)

        # Guardar vulnerabilidades en BD
        resultados_db = db_manager.obtener_resultados(escaneo_id)
        for vuln in analisis['vulnerabilidades']:
            for res_db in resultados_db:
                if res_db.get('puerto') == vuln.get('puerto'):
                    db_manager.guardar_vulnerabilidad(
                        res_db.get('id'),
                        vuln.get('puerto'),
                        vuln.get('servicio'),
                        vuln.get('cve'),
                        vuln.get('titulo'),
                        vuln.get('severidad'),
                        vuln.get('descripcion'),
                        vuln.get('recomendacion')
                    )
                    break

        # Finalizar escaneo
        db_manager.finalizar_escaneo(
            escaneo_id,
            len([r for r in resultados if r.get('estado') == 'open']),
            analisis['total'],
            analisis['severidad_maxima']
        )

        # Marcar como completado en memoria (no bloquear por PDF)
        escaneos_activos[escaneo_id]['estado'] = 'completado'

        # Generar PDF sin bloquear el estado
        try:
            escaneo_info = db_manager.obtener_escaneo(escaneo_id)
            resumen = analyzer.generar_resumen_ejecutivo(analisis)
            pdf_path = pdf_generator.generar_reporte(
                escaneo_info,
                resultados,
                analisis['vulnerabilidades'],
                resumen,
                tipo_escaneo=tipo_escaneo
            )
            escaneos_activos[escaneo_id]['pdf'] = pdf_path
        except Exception as e_pdf:
            logger.error(f"Error generando PDF para escaneo {escaneo_id}: {e_pdf}")

    except Exception as e:
        logger.error(f"Error en escaneo {escaneo_id}: {e}")
        traceback.print_exc()  # ← aquí verás la línea exacta
        escaneos_activos[escaneo_id]['estado'] = 'error'
        escaneos_activos[escaneo_id]['error'] = str(e)


@app.route('/api/estado/<int:escaneo_id>')
@login_required
def obtener_estado(escaneo_id):
    """Obtiene el estado de un escaneo para el frontend."""
    try:
        # 1) Si está en memoria (escaneo activo o recién terminado)
        estado_info = escaneos_activos.get(escaneo_id)
        if estado_info:
            estado_actual = estado_info.get('estado', 'en_proceso')
            if estado_actual == 'completado':
                escaneo = db_manager.obtener_escaneo(escaneo_id)
                vulnerabilidades = db_manager.obtener_vulnerabilidades(escaneo_id)

                return jsonify({
                    'estado': 'completado',
                    'escaneo': dict(escaneo) if escaneo else {},
                    'total_vulnerabilidades': len(vulnerabilidades),
                    'pdf_disponible': True
                })

            # Si está en proceso, validar contra BD por si ya terminó
            if estado_actual in ['en_proceso', 'en proceso']:
                escaneo = db_manager.obtener_escaneo(escaneo_id)
                if escaneo and escaneo.get('estado') == 'completado':
                    escaneos_activos[escaneo_id]['estado'] = 'completado'
                    vulnerabilidades = db_manager.obtener_vulnerabilidades(escaneo_id)
                    return jsonify({
                        'estado': 'completado',
                        'escaneo': dict(escaneo),
                        'total_vulnerabilidades': len(vulnerabilidades),
                        'pdf_disponible': True
                    })

            # En proceso o error → SIEMPRE devolver objeto, no lista
            return jsonify({
                'estado': estado_actual,
                'error': estado_info.get('error', '')
            })

        # 2) Si no está en memoria, buscarlo en BD (ya terminado antes)
        escaneo = db_manager.obtener_escaneo(escaneo_id)
        if escaneo:
            return jsonify({
                'estado': escaneo.get('estado', 'desconocido'),
                'escaneo': dict(escaneo),
                'total_vulnerabilidades': escaneo.get('vulnerabilidades_totales', 0),
                'pdf_disponible': True
            })

        # 3) No existe
        return jsonify({'estado': 'no_encontrado', 'error': 'Escaneo no encontrado'}), 404

    except Exception as e:
        logger.error(f"Error obteniendo estado: {e}")
        return jsonify({'estado': 'error', 'error': str(e)}), 500


    
@app.route('/api/resultados/<int:escaneo_id>')
@login_required
def obtener_resultados(escaneo_id):
    """Obtiene los resultados detallados de un escaneo"""
    try:
        escaneo = db_manager.obtener_escaneo(escaneo_id)
        resultados = db_manager.obtener_resultados(escaneo_id)
        vulnerabilidades = db_manager.obtener_vulnerabilidades(escaneo_id)

        return jsonify({
            'escaneo' :dict(escaneo) if escaneo else {},
            'resultados' : resultados,
            'vulnerabilidades' : vulnerabilidades,
            'estadisticas' :{
                'total_puertos_escaneados' : len(resultados),
                'puertos_abiertos' :len([r for r in resultados if r['estado'] == 'open']),
                'total_vulnerabilidades' : len(vulnerabilidades)
            }
        })
    
    except Exception as e: 
        logger.error(f"Error obteniendo resultados: {e}")
        return jsonify({'error':str (e)}), 500
    
@app.route('/api/pdf/<int:escaneo_id>')
@login_required
def descargar_pdf(escaneo_id):
    """Descargar el PDF del reporte"""
    try:
        escaneo = db_manager.obtener_escaneo(escaneo_id)
        if not escaneo:
            return jsonify({'error': 'Escaneo no encontrado'}), 404

        resultados = db_manager.obtener_resultados(escaneo_id)
        vulnerabilidades = db_manager.obtener_vulnerabilidades(escaneo_id)
        analisis = analyzer.analizar_escaneo_completo(resultados)
        resumen = analyzer.generar_resumen_ejecutivo(analisis)

        tipo_mem = escaneos_activos.get(escaneo_id, {}).get('tipo') if escaneos_activos.get(escaneo_id) else None
        tipo_final = tipo_mem or escaneo.get('tipo')
        pdf_path = pdf_generator.generar_reporte(
            dict(escaneo),
            resultados,
            vulnerabilidades,
            resumen,
            tipo_escaneo=tipo_final
        )

        return send_file(
            pdf_path,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=os.path.basename(pdf_path)
        )

    except Exception as e:
        logger.error(f"Error descargando PDF: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/historial')
@login_required
def obtener_historial():
    """Obtiene el historial de escaneos"""
    try:
        historial =db_manager.obtener_historial(limite=20)
        return jsonify({'historial': historial})
    except Exception as e:
        logger.error(f"Error obteniendo historial: {e}")
        return jsonify({'error' :str(e)}), 500

@app.route('/api/estadisticas')
@login_required
def obtener_estadisticas():
    """Obtiene estadisticas generales"""
    try:
        stats = db_manager.obtener_estadisticas()
        return jsonify(stats)
    except Exception as e:
        logger.error(f"Error obteniendo estadisticas: {e}")
        return jsonify({'error': str(e)}), 500

@app.errorhandler(404)
def error_404(error):
    """Maneja errores 404"""
    return render_template('error.html', error='Página no encontrada'), 404

@app.errorhandler(500)
def error_500(error):
    """Maneja errores 500"""
    return render_template('error.html', error='Error interno del servidor'), 500

if __name__ == '__main__':
    logger.info(f"Iniciando aplicacion en {FLASK_HOST}:{FLASK_PORT}")
    print(f"\n{'='*60}")
    print(f"SISTEMA DE DETECCION DE VULNERABILIDADES")
    print(f"\n{'='*60}")
    print(f"Accediendo a: http://{FLASK_HOST}:{FLASK_PORT}")
    print(f"\n{'='*60}")

    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=True)

##@app.route('/api/descargar/<int:escaneo_id>')
##def descargar_pdf(escaneo_id):
#    """Descarga el PDF del escaneo."""
#    if escaneo_id not in escaneos_activos:
#        return {'error': 'Escaneo no encontrado'}, 404
#    
#    pdf_path = escaneos_activos[escaneo_id].get('pdf')
#    if not pdf_path or not os.path.exists(pdf_path):
#        return {'error': 'PDF no disponible'}, 404
#    
#   return send_file(
#        pdf_path,
#        as_attachment=True,
#        download_name=f"reporte_escaneo_{escaneo_id}.pdf"
#    )-->
