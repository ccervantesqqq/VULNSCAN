"""Modulo generador de reportes PDF.
Crea reportes con tablas, graficos y analisis detallados.
"""

import time
from fpdf import FPDF 
from datetime import datetime
import logging
from config import REPORTS_DIR, APP_NAME, APP_VERSION, SEVERITY_LEVELS
import os

logger = logging.getLogger(__name__)

class PDFReportGenerator:
    """Generador de reportes PDF visualmente mejorados."""

    def __init__(self):
        self.pdf = FPDF(orientation='P', unit='mm', format='A4')
        self.pdf.set_auto_page_break(auto=True, margin=10)
        self.colors = {
            'CRITICA': (220, 20, 60),      # Rojo intenso
            'ALTA': (255, 140, 0),         # Naranja
            'MEDIA': (255, 200, 0),        # Amarillo
            'BAJA': (0, 150, 136),         # Teal
            'INFORMATIVA': (100, 149, 237) # Azul
        }

    def generar_reporte(self, escaneo_info, resultados, vulnerabilidades, resumen):
        """Genera un reporte PDF profesional."""
        try:
            self._generar_portada(escaneo_info)
            self.pdf.add_page()
            self._generar_indice()
            self.pdf.add_page()
            self._generar_resumen_ejecutivo(resumen, escaneo_info)
            self.pdf.add_page()
            self._generar_detalles_tecnicos(resultados)
            self.pdf.add_page()
            self._generar_hallazgos(vulnerabilidades)
            self.pdf.add_page()
            self._generar_recomendaciones(vulnerabilidades)

            # Guardar PDF
            pdf_filename = f"reporte_escaneo_{int(time.time())}.pdf"
            pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
            self.pdf.output(pdf_path)
            
            logger.info(f"PDF generado exitosamente: {pdf_path}")
            return pdf_path

        except Exception as e:
            logger.error(f"Error generando PDF: {e}")
            raise

    def _generar_portada(self, escaneo_info):
        """Portada profesional con colores."""
        self.pdf.add_page()
        
        # Fondo de color
        self.pdf.set_fill_color(31, 78, 121)  # Azul oscuro
        self.pdf.rect(0, 0, 210, 297, 'F')
        
        # Título principal
        self.pdf.set_font("Arial", "B", 28)
        self.pdf.set_text_color(255, 255, 255)
        self.pdf.ln(80)
        self.pdf.cell(0, 20, "REPORTE DE SEGURIDAD", ln=True, align='C')
        
        # Subtítulo
        self.pdf.set_font("Arial", "B", 16)
        self.pdf.cell(0, 10, "ESCANEO DE VULNERABILIDADES", ln=True, align='C')
        
        # Información del escaneo
        self.pdf.ln(30)
        self.pdf.set_font("Arial", "", 12)
        self.pdf.set_text_color(200, 200, 200)
        self.pdf.cell(0, 8, f"Host: {escaneo_info.get('target', 'N/A')}", ln=True, align='C')
        self.pdf.cell(0, 8, f"Fecha: {escaneo_info.get('fecha', 'N/A')}", ln=True, align='C')
        self.pdf.cell(0, 8, f"Tipo: {escaneo_info.get('tipo', 'N/A')}", ln=True, align='C')

    def _generar_indice(self):
        """Tabla de contenidos."""
        self.pdf.set_font("Arial", "B", 16)
        self.pdf.set_text_color(31, 78, 121)
        self.pdf.cell(0, 10, "Tabla de Contenidos", ln=True)
        self.pdf.ln(5)
        
        self.pdf.set_font("Arial", "", 11)
        self.pdf.set_text_color(0, 0, 0)
        items = [
            "1. Portada",
            "2. Resumen Ejecutivo",
            "3. Detalles Tecnicos",
            "4. Hallazgos de Seguridad",
            "5. Recomendaciones Generales"
        ]
        for item in items:
            self.pdf.cell(0, 6, item, ln=True)

    def _generar_resumen_ejecutivo(self, resumen, escaneo_info):
        """Resumen ejecutivo mejorado."""
        self.pdf.set_font("Arial", "B", 14)
        self.pdf.set_text_color(31, 78, 121)
        self.pdf.cell(0, 10, "Resumen Ejecutivo", ln=True)
        self.pdf.ln(3)
        
        self.pdf.set_font("Arial", "", 11)
        self.pdf.set_text_color(0, 0, 0)
        
        # Box con información
        self.pdf.set_fill_color(240, 240, 240)
        self.pdf.cell(0, 8, f"Host: {str(escaneo_info.get('target', 'N/A'))[:50]}", ln=True, fill=True)
        self.pdf.cell(0, 8, f"Tipo de Escaneo: {str(escaneo_info.get('tipo', 'N/A'))[:50]}", ln=True, fill=True)
        
        if isinstance(resumen, dict):
            vuln_total = resumen.get('total', 0)
            severidad = resumen.get('severidad_maxima', 'N/A')
            
            self.pdf.cell(0, 8, f"Vulnerabilidades Encontradas: {vuln_total}", ln=True, fill=True)
            
            # Color según severidad
            color_sev = self.colors.get(str(severidad), (0, 0, 0))
            self.pdf.set_fill_color(*color_sev)
            self.pdf.set_text_color(255, 255, 255)
            self.pdf.cell(0, 8, f"Severidad Maxima: {severidad}", ln=True, fill=True)
            self.pdf.set_text_color(0, 0, 0)

    def _generar_detalles_tecnicos(self, resultados):
        """Tabla de puertos con colores."""
        self.pdf.set_font("Arial", "B", 14)
        self.pdf.set_text_color(31, 78, 121)
        self.pdf.cell(0, 10, "Detalles Tecnicos", ln=True)
        self.pdf.ln(5)
        
        # Encabezados de tabla
        self.pdf.set_font("Arial", "B", 10)
        self.pdf.set_fill_color(31, 78, 121)
        self.pdf.set_text_color(255, 255, 255)
        col_width = 47
        self.pdf.cell(col_width, 7, "Puerto", border=1, fill=True, align='C')
        self.pdf.cell(col_width, 7, "Estado", border=1, fill=True, align='C')
        self.pdf.cell(col_width, 7, "Servicio", border=1, fill=True, align='C')
        self.pdf.cell(col_width, 7, "Version", border=1, fill=True, align='C')
        self.pdf.ln()
        
        # Datos de puertos
        self.pdf.set_font("Arial", "", 9)
        self.pdf.set_text_color(0, 0, 0)
        for resultado in resultados[:20]:
            if resultado.get('estado') == 'open':
                # Alternar color de fondo
                self.pdf.set_fill_color(245, 245, 245)
                puerto = str(resultado.get('puerto', ''))[:10]
                estado = str(resultado.get('estado', ''))[:10]
                servicio = str(resultado.get('servicio', 'N/A'))[:12]
                version = str(resultado.get('version', 'N/A'))[:12]
                
                self.pdf.cell(col_width, 6, puerto, border=1, fill=True)
                self.pdf.cell(col_width, 6, estado, border=1, fill=True)
                self.pdf.cell(col_width, 6, servicio, border=1, fill=True)
                self.pdf.cell(col_width, 6, version, border=1, fill=True)
                self.pdf.ln()

    def _generar_hallazgos(self, vulnerabilidades):
        """Hallazgos con iconos de severidad."""
        self.pdf.set_font("Arial", "B", 14)
        self.pdf.set_text_color(31, 78, 121)
        self.pdf.cell(0, 10, "Hallazgos de Seguridad", ln=True)
        self.pdf.ln(5)

        if not vulnerabilidades:
            self.pdf.set_font("Arial", "", 11)
            self.pdf.cell(0, 6, "No se detectaron vulnerabilidades.", ln=True)
            return

        self.pdf.set_font("Arial", "", 10)

        for vuln in vulnerabilidades[:15]:
            if not isinstance(vuln, dict):
                continue

            severidad = vuln.get('severidad', 'BAJA')
            color = self.colors.get(severidad, (0, 0, 0))

            # Color de texto según severidad
            self.pdf.set_text_color(*color)
            
            puerto = str(vuln.get('puerto', 'N/A'))
            titulo = str(vuln.get('titulo', 'N/A'))[:60]
            linea = f"[{severidad}] Puerto {puerto}: {titulo}"

            self.pdf.cell(0, 7, linea, ln=True)

        self.pdf.set_text_color(0, 0, 0)

    def _generar_recomendaciones(self, vulnerabilidades):
        """Recomendaciones formateadas."""
        self.pdf.set_font("Arial", "B", 14)
        self.pdf.set_text_color(31, 78, 121)
        self.pdf.cell(0, 10, "Recomendaciones Generales", ln=True)
        self.pdf.ln(5)

        self.pdf.set_font("Arial", "", 10)
        self.pdf.set_text_color(0, 0, 0)

        buenas_practicas = [
            "Mantener sistemas actualizados con los ultimos parches.",
            "Deshabilitar servicios y puertos innecesarios.",
            "Implementar autenticacion fuerte y MFA.",
            "Restringir acceso remoto mediante VPN.",
            "Monitorear logs y generar alertas.",
            "Realizar escaneos periodicos de vulnerabilidades."
        ]

        for practica in buenas_practicas:
            texto = f"- {practica}"[:85]
            self.pdf.set_fill_color(245, 245, 245)
            self.pdf.cell(0, 7, texto, ln=True, fill=True)

        self.pdf.ln(5)







