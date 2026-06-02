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
    """Generador de reportes PDF con diseño moderno y profesional."""

    def __init__(self):
        self.pdf = FPDF(orientation='P', unit='mm', format='A4')
        self.pdf.set_auto_page_break(auto=True, margin=15)
        
        # Paleta de colores moderna
        self.colors = {
            'CRITICA': (231, 76, 60),      # Rojo moderno
            'ALTA': (243, 156, 18),        # Naranja vibrante
            'MEDIA': (241, 196, 15),       # Amarillo dorado
            'BAJA': (52, 152, 219),        # Azul cielo
            'INFORMATIVA': (149, 165, 166), # Gris azulado
            'primary': (41, 128, 185),      # Azul principal
            'secondary': (52, 73, 94),      # Azul oscuro
            'accent': (26, 188, 156),       # Verde agua
            'background': (236, 240, 241),  # Gris claro
            'text': (44, 62, 80)            # Gris oscuro texto
        }
        
        # Márgenes consistentes
        self.margin_left = 15
        self.margin_right = 15
        self.margin_top = 25
        self.content_width = 210 - self.margin_left - self.margin_right
        self.title_gap = 6
        self.section_gap = 8

    def generar_reporte(self, escaneo_info, resultados, vulnerabilidades, resumen, tipo_escaneo=None):
        """Genera un reporte PDF profesional con diseño moderno."""
        try:
            self._esc_info = escaneo_info
            self.pdf = FPDF(orientation='P', unit='mm', format='A4')
            self.pdf.set_auto_page_break(auto=True, margin=15)
            self.pdf.alias_nb_pages()
            
            # Procesar fecha
            fecha_val = None
            if isinstance(escaneo_info, dict):
                fecha_val = escaneo_info.get('fecha_fin') or escaneo_info.get('fecha_inicio') or escaneo_info.get('fecha')
            
            try:
                if fecha_val:
                    fecha_dt = datetime.fromisoformat(str(fecha_val).replace(' ', 'T').split('.')[0])
                else:
                    fecha_dt = datetime.now()
            except:
                try:
                    fecha_dt = datetime.strptime(str(fecha_val), '%Y-%m-%d %H:%M:%S') if fecha_val else datetime.now()
                except:
                    fecha_dt = datetime.now()
            
            nombre_fecha = fecha_dt.strftime('%Y-%m-%d')
            
            # Procesar ID
            escaneo_id_val = None
            if isinstance(escaneo_info, dict):
                escaneo_id_val = escaneo_info.get('id') or escaneo_info.get('escaneo_id')
            id_str = str(escaneo_id_val) if escaneo_id_val is not None else str(int(time.time()))
            
            self.display_fecha = fecha_dt.strftime('%Y-%m-%d %H:%M')
            self.display_tipo = (
                'Rápido' if tipo_escaneo == 'rapido' else ('Completo' if tipo_escaneo == 'completo' else 'Desconocido')
            )
            
            # Generar secciones del reporte
            self._generar_portada(escaneo_info)
            self._add_page_with_header(escaneo_info)
            self._generar_resumen_ejecutivo(resumen, escaneo_info)
            if any(r.get('estado') == 'open' for r in resultados):
                self._generar_detalles_tecnicos(resultados)
            if vulnerabilidades:
                self._generar_hallazgos(vulnerabilidades)
            self._generar_recomendaciones(vulnerabilidades)

            # Guardar PDF
            pdf_filename = f"EscaneoVulnerabilidades_{nombre_fecha}_{id_str}.pdf"
            pdf_path = os.path.join(REPORTS_DIR, pdf_filename)
            self.pdf.output(pdf_path)
            
            logger.info(f"PDF generado exitosamente: {pdf_path}")
            return pdf_path

        except Exception as e:
            logger.error(f"Error generando PDF: {e}")
            raise

    def _safe_text(self, text):
        try:
            return str(text).encode('latin-1').decode('latin-1')
        except Exception:
            return str(text).encode('latin-1', 'ignore').decode('latin-1')

    def _calc_multicell_height(self, text, width, line_height):
        lines = str(text).split('\n')
        total = 0
        for line in lines:
            w = self.pdf.get_string_width(line)
            if width <= 0:
                parts = 1
            else:
                parts = int(w // width) + (1 if (w % width) > 0 else 0)
            if parts < 1:
                parts = 1
            total += parts
        return max(line_height, total * line_height)

    def _generar_portada(self, escaneo_info):
        """Portada moderna con gradiente y diseño minimalista."""
        self.pdf.add_page()
        
        # Fondo con gradiente simulado (bandas de color)
        for i in range(0, 297, 3):
            opacity = 41 + int((128 - 41) * (i / 297))
            self.pdf.set_fill_color(opacity, opacity + 40, 185 - int(i/3))
            self.pdf.rect(0, i, 210, 3, 'F')
        
        # Logo/Icono circular simulado (decorativo)
        self.pdf.set_fill_color(255, 255, 255)
        self.pdf.ellipse(85, 60, 40, 40, 'F')
        self.pdf.set_fill_color(*self.colors['accent'])
        self.pdf.ellipse(88, 63, 34, 34, 'F')
        
        # Título principal
        self.pdf.set_font("Arial", "B", 32)
        self.pdf.set_text_color(255, 255, 255)
        self.pdf.set_xy(0, 115)
        self.pdf.cell(210, 15, "REPORTE DE", 0, 1, 'C')
        self.pdf.cell(210, 15, "SEGURIDAD", 0, 1, 'C')
        
        # Línea decorativa
        self.pdf.set_draw_color(255, 255, 255)
        self.pdf.set_line_width(0.8)
        self.pdf.line(70, 152, 140, 152)
        
        # Subtítulo
        self.pdf.set_font("Arial", "", 14)
        self.pdf.set_text_color(255, 255, 255)
        self.pdf.set_xy(0, 158)
        self.pdf.cell(210, 8, "Análisis de Vulnerabilidades", 0, 1, 'C')
        
        # Información en cards
        self.pdf.set_xy(30, 185)
        card_y = 185
        
        # Card Host
        self._draw_info_card(30, card_y, 150, "Host Analizado", 
                            str(escaneo_info.get('target', 'N/A'))[:40])
        
        # Card Fecha
        self._draw_info_card(30, card_y + 22, 73, "Fecha", 
                            getattr(self, 'display_fecha', 'N/A'))
        
        # Card Tipo
        self._draw_info_card(107, card_y + 22, 73, "Tipo de Escaneo", 
                            getattr(self, 'display_tipo', 'N/A'))
        
        # Footer con marca de agua
        self.pdf.set_font("Arial", "I", 9)
        self.pdf.set_text_color(255, 255, 255)
        self.pdf.set_xy(0, 270)
        self.pdf.cell(210, 6, f"Generado por {APP_NAME} v{APP_VERSION}", 0, 1, 'C')
        self.pdf.cell(210, 6, datetime.now().strftime('%d de %B de %Y'), 0, 1, 'C')

    def _draw_info_card(self, x, y, width, label, value):
        """Dibuja una tarjeta de información con estilo moderno."""
        # Sombra (simulada sin alpha)
        self.pdf.set_fill_color(220, 220, 220)
        self.pdf.rect(x + 1, y + 1, width, 16, 'F')
        
        # Card blanco
        self.pdf.set_fill_color(255, 255, 255)
        self.pdf.rect(x, y, width, 16, 'F')
        
        # Label
        self.pdf.set_font("Arial", "B", 8)
        self.pdf.set_text_color(*self.colors['secondary'])
        self.pdf.set_xy(x + 3, y + 3)
        self.pdf.cell(width - 6, 5, label, 0, 0, 'L')
        
        # Value
        self.pdf.set_font("Arial", "", 10)
        self.pdf.set_text_color(*self.colors['text'])
        self.pdf.set_xy(x + 3, y + 9)
        self.pdf.cell(width - 6, 5, value, 0, 0, 'L')

    def _add_page_with_header(self, escaneo_info):
        """Agrega una página con encabezado moderno."""
        self.pdf.add_page()
        self._draw_modern_header(escaneo_info)

    def _ensure_space(self, height):
        usable_height = self.pdf.h - self.pdf.b_margin
        if self.pdf.get_y() + height > usable_height:
            self._add_page_with_header(self._esc_info)
            return True
        return False

    def _draw_modern_header(self, escaneo_info):
        """Encabezado moderno con línea de acento."""
        # Barra superior
        self.pdf.set_fill_color(*self.colors['secondary'])
        self.pdf.rect(0, 0, 210, 20, 'F')
        
        # Línea de acento
        self.pdf.set_fill_color(*self.colors['accent'])
        self.pdf.rect(0, 20, 210, 2, 'F')
        
        # Texto del encabezado
        self.pdf.set_font("Arial", "B", 10)
        self.pdf.set_text_color(255, 255, 255)
        self.pdf.set_xy(self.margin_left, 7)
        
        target_txt = str(escaneo_info.get('target', 'N/A')) if isinstance(escaneo_info, dict) else 'N/A'
        self.pdf.cell(self.content_width / 2, 6, f"{APP_NAME} v{APP_VERSION}", 0, 0, 'L')
        
        self.pdf.set_font("Arial", "", 9)
        self.pdf.cell(self.content_width / 2, 6, f"Host: {target_txt[:30]}", 0, 0, 'R')
        
        # Reset
        self.pdf.set_text_color(*self.colors['text'])
        self.pdf.set_y(self.margin_top)

    def _draw_section_title(self, title, icon=""):
        """Dibuja un título de sección con estilo moderno."""
        current_y = self.pdf.get_y()
        
        # Barra lateral de color
        self.pdf.set_fill_color(*self.colors['accent'])
        self.pdf.rect(self.margin_left, current_y, 4, 10, 'F')
        
        # Título
        self.pdf.set_font("Arial", "B", 16)
        self.pdf.set_text_color(*self.colors['primary'])
        self.pdf.set_x(self.margin_left + 8)
        self.pdf.cell(self.content_width - 8, 10, f"{icon} {title}", 0, 1, 'L')
        
        # Línea decorativa
        self.pdf.set_draw_color(*self.colors['background'])
        self.pdf.set_line_width(0.5)
        current_y = self.pdf.get_y()
        self.pdf.line(self.margin_left, current_y, self.margin_left + self.content_width, current_y)
        
        self.pdf.ln(self.title_gap)
        self.pdf.set_text_color(*self.colors['text'])

    def _generar_resumen_ejecutivo(self, resumen, escaneo_info):
        """Resumen con diseño de dashboard."""
        self._draw_section_title("Resumen", "")
        
        if not isinstance(resumen, dict):
            return
        
        vuln_total = resumen.get('total', 0)
        severidad = resumen.get('severidad_maxima', 'BAJA')
        
        # Métrica principal - Total de vulnerabilidades
        self._draw_metric_card(self.margin_left, self.pdf.get_y(), 
                            self.content_width, vuln_total, 
                            "Vulnerabilidades Encontradas",
                            self.colors['primary'])
        
        self.pdf.ln(3)
        
        # Cards de información
        card_width = (self.content_width - 6) / 3
        start_y = self.pdf.get_y()
        
        # Card 1: Host
        self._draw_detail_card(self.margin_left, start_y, card_width, 
                            "Host Objetivo", 
                            str(escaneo_info.get('target', 'N/A'))[:20])
        
        # Card 2: Tipo de escaneo
        self._draw_detail_card(self.margin_left + card_width + 3, start_y, card_width,
                            "Tipo de Escaneo", 
                            getattr(self, 'display_tipo', 'N/A'))
        
        # Card 3: Severidad máxima
        color_sev = self.colors.get(str(severidad), self.colors['BAJA'])
        self._draw_detail_card(self.margin_left + 2 * (card_width + 3), start_y, card_width,
                            "Severidad Máxima", 
                            str(severidad), color_sev)
        
        self.pdf.set_y(start_y + 30)
        
        # Distribución por severidad
        if 'por_severidad' in resumen:
            self._draw_severity_distribution(resumen['por_severidad'])
        self.pdf.ln(self.section_gap)

    def _draw_bullet_list(self, items):
        self.pdf.set_font("Arial", "", 10)
        self.pdf.set_text_color(*self.colors['text'])
        for item in items:
            self.pdf.set_x(self.margin_left + 8)
            txt = "- " + self._safe_text(str(item))
            self.pdf.multi_cell(self.content_width - 16, 5, txt)
        self.pdf.ln(2)

    def generar_presentacion(self, meta=None):
        try:
            self.pdf = FPDF(orientation='P', unit='mm', format='A4')
            self.pdf.set_auto_page_break(auto=True, margin=15)
            fecha = datetime.now()
            info = meta or {}
            portada_info = {'target': info.get('titulo', 'VULNSCAN')}
            self._generar_portada(portada_info)
            self._add_page_with_header(portada_info)
            self._draw_section_title("Tecnologías", "")
            self._draw_bullet_list([
                "Backend: Python + Flask",
                "Autenticación: Flask-Login",
                "Escaneo: Nmap (python-nmap)",
                "Base de datos: SQLite",
                "Reportes: FPDF (PDF)"
            ])
            self._draw_section_title("Arquitectura", "")
            self._draw_bullet_list([
                "Usuario → Flask → Nmap → SQLite → Analyzer → PDF",
                "Escaneo en segundo plano con hilos",
                "API para iniciar escaneo, consultar estado y descargar PDF"
            ])
            self._draw_section_title("Flujo de Uso", "")
            self._draw_bullet_list([
                "Login de usuario",
                "Dashboard con estadísticas e historial",
                "Nuevo escaneo: objetivo + tipo (Rápido/Completo)",
                "Descarga de reporte PDF al finalizar"
            ])
            self._draw_section_title("Tipos de Escaneo", "")
            self._draw_bullet_list([
                "Rápido: puertos comunes, menor tiempo",
                "Completo: todos los puertos + scripts, mayor profundidad",
                "El tipo se guarda en BD y se muestra en el PDF"
            ])
            self._add_page_with_header(portada_info)
            self._draw_section_title("Nmap", "")
            self._draw_bullet_list([
                "Estándar de facto para escaneo de red",
                "Detección de servicios y versiones",
                "Integración robusta con python-nmap"
            ])
            self._draw_section_title("SQLite", "")
            self._draw_bullet_list([
                "Persistencia de escaneos, resultados, vulnerabilidades y usuarios",
                "Ligero y sin servidor, ideal para demos",
                "Fácil de portar y respaldar"
            ])
            self._draw_section_title("Reporte PDF", "")
            self._draw_bullet_list([
                "Portada, resumen ejecutivo y detalles técnicos",
                "Hallazgos agrupados por puerto y recomendaciones",
                "Documento formal listo para entregar"
            ])
            self._add_page_with_header(portada_info)
            self._draw_section_title("Demo", "")
            self._draw_bullet_list([
                "Iniciar sesión como admin",
                "Lanzar escaneo rápido a host de prueba",
                "Esperar estado 'Completado' y descargar PDF",
                "Recorrer secciones del reporte"
            ])
            self._draw_section_title("Limitaciones y Futuro", "")
            self._draw_bullet_list([
                "Requiere Nmap instalado localmente",
                "Orientado a un host por vez",
                "Futuro: múltiples hosts, roles, exportaciones y alertas"
            ])
            self._draw_section_title("Conclusiones", "")
            self._draw_bullet_list([
                "Solución web usable sobre Nmap",
                "Integración completa: escaneo, análisis, persistencia y reporte",
                "Base sólida para evolucionar a producción"
            ])
            filename = f"Presentacion_VULNSCAN_{fecha.strftime('%Y-%m-%d')}.pdf"
            path = os.path.join(REPORTS_DIR, filename)
            self.pdf.output(path)
            return path
        except Exception as e:
            logger.error(f"Error generando presentación: {e}")
            raise
    def _draw_metric_card(self, x, y, width, value, label, color):
        """Dibuja una tarjeta de métrica destacada."""
        height = 35
        
        # Sombra
        self.pdf.set_fill_color(200, 200, 200)
        self.pdf.rect(x + 1, y + 1, width, height, 'F')
        
        # Fondo degradado simulado
        for i in range(0, int(height), 2):
            alpha = 240 + int(15 * (i / height))
            # Asegurar que los valores no excedan 255
            c1 = min(alpha, 255)
            c2 = min(alpha + 5, 255)
            self.pdf.set_fill_color(c1, c1, c2)
            self.pdf.rect(x, y + i, width, 2, 'F')
        
        # Borde de acento
        self.pdf.set_draw_color(*color)
        self.pdf.set_line_width(1)
        self.pdf.rect(x, y, width, height, 'D')
        
        # Valor grande
        self.pdf.set_font("Arial", "B", 36)
        self.pdf.set_text_color(*color)
        self.pdf.set_xy(x, y + 5)
        self.pdf.cell(width, 15, str(value), 0, 0, 'C')
        
        # Label
        self.pdf.set_font("Arial", "", 11)
        self.pdf.set_text_color(*self.colors['secondary'])
        self.pdf.set_xy(x, y + 22)
        self.pdf.cell(width, 8, label, 0, 0, 'C')
        self.pdf.set_y(y + height + 2)

    def _draw_detail_card(self, x, y, width, label, value, color=None):
        """Dibuja una tarjeta de detalle pequeña."""
        height = 25
        
        if color is None:
            color = self.colors['secondary']
        
        # Fondo
        self.pdf.set_fill_color(248, 249, 250)
        self.pdf.rect(x, y, width, height, 'F')
        
        # Borde
        self.pdf.set_draw_color(220, 220, 220)
        self.pdf.set_line_width(0.3)
        self.pdf.rect(x, y, width, height, 'D')
        
        # Barra superior de color
        self.pdf.set_fill_color(*color)
        self.pdf.rect(x, y, width, 3, 'F')
        
        # Label
        self.pdf.set_font("Arial", "B", 8)
        self.pdf.set_text_color(*self.colors['secondary'])
        self.pdf.set_xy(x + 2, y + 6)
        self.pdf.cell(width - 4, 5, label, 0, 0, 'C')
        
        # Value
        self.pdf.set_font("Arial", "", 10)
        self.pdf.set_text_color(*self.colors['text'])
        self.pdf.set_xy(x + 2, y + 13)
        self.pdf.cell(width - 4, 6, str(value), 0, 0, 'C')

    def _draw_severity_distribution(self, por_severidad):
        """Dibuja la distribución de severidades con barras."""
        self.pdf.ln(5)
        self.pdf.set_font("Arial", "B", 11)
        self.pdf.set_text_color(*self.colors['text'])
        self.pdf.set_x(self.margin_left)
        self.pdf.cell(self.content_width, 8, "Distribución por Severidad", 0, 1, 'L')
        
        max_val = max(por_severidad.values()) if por_severidad.values() else 1
        
        for severidad, cantidad in por_severidad.items():
            if cantidad == 0:
                continue
            
            # Label
            self.pdf.set_font("Arial", "", 9)
            self.pdf.set_x(self.margin_left)
            self.pdf.cell(30, 6, str(severidad), 0, 0, 'L')
            
            # Barra
            bar_width = (self.content_width - 40) * (cantidad / max_val) if max_val > 0 else 0
            bar_x = self.margin_left + 32
            bar_y = self.pdf.get_y()
            
            # Fondo de la barra
            self.pdf.set_fill_color(230, 230, 230)
            self.pdf.rect(bar_x, bar_y + 1, self.content_width - 40, 5, 'F')
            
            # Barra de color
            color = self.colors.get(str(severidad), self.colors['BAJA'])
            self.pdf.set_fill_color(*color)
            self.pdf.rect(bar_x, bar_y + 1, bar_width, 5, 'F')
            
            # Cantidad
            self.pdf.set_x(bar_x + self.content_width - 40 + 2)
            self.pdf.cell(6, 6, str(cantidad), 0, 1, 'L')

    def _generar_detalles_tecnicos(self, resultados):
        """Tabla de puertos con diseño moderno."""
        self._draw_section_title("Detalles Técnicos", "")
        
        # Tabla con diseño moderno
        col_widths = [25, 25, 60, 70]
        headers = ["Puerto", "Estado", "Servicio", "Versión"]
        
        # Encabezado de tabla
        self.pdf.set_font("Arial", "B", 9)
        self.pdf.set_fill_color(*self.colors['secondary'])
        self.pdf.set_text_color(255, 255, 255)
        
        x_start = self.margin_left
        for i, header in enumerate(headers):
            self.pdf.set_xy(x_start, self.pdf.get_y())
            self.pdf.cell(col_widths[i], 8, header, 0, 0, 'C', True)
            x_start += col_widths[i]
        self.pdf.ln()
        
        # Filas de datos
        self.pdf.set_font("Arial", "", 8)
        self.pdf.set_text_color(*self.colors['text'])
        
        row_count = 0
        for resultado in resultados[:25]:
            if resultado.get('estado') != 'open':
                continue
            if self._ensure_space(9):
                self._draw_section_title("Detalles Técnicos", "")
                self.pdf.set_font("Arial", "B", 9)
                self.pdf.set_fill_color(*self.colors['secondary'])
                self.pdf.set_text_color(255, 255, 255)
                x_start = self.margin_left
                for i, header in enumerate(headers):
                    self.pdf.set_xy(x_start, self.pdf.get_y())
                    self.pdf.cell(col_widths[i], 8, header, 0, 0, 'C', True)
                    x_start += col_widths[i]
                self.pdf.ln()
            
            # Alternar color de fondo
            if row_count % 2 == 0:
                self.pdf.set_fill_color(255, 255, 255)
            else:
                self.pdf.set_fill_color(248, 249, 250)
            
            puerto = str(resultado.get('puerto', ''))[:10]
            estado = str(resultado.get('estado', ''))[:10]
            servicio = str(resultado.get('servicio', 'N/A'))[:25]
            version = str(resultado.get('version', 'N/A'))[:30]
            
            x_start = self.margin_left
            y_pos = self.pdf.get_y()
            
            self.pdf.set_xy(x_start, y_pos)
            self.pdf.cell(col_widths[0], 7, puerto, 1, 0, 'C', True)
            self.pdf.cell(col_widths[1], 7, estado, 1, 0, 'C', True)
            self.pdf.cell(col_widths[2], 7, servicio, 1, 0, 'L', True)
            self.pdf.cell(col_widths[3], 7, version, 1, 1, 'L', True)
            
            row_count += 1

        self.pdf.ln(self.section_gap)

    def _generar_hallazgos(self, vulnerabilidades):
        self._draw_section_title("Hallazgos de Seguridad", "")
        
        if not vulnerabilidades:
            self.pdf.set_font("Arial", "", 11)
            self.pdf.set_text_color(*self.colors['text'])
            self.pdf.set_x(self.margin_left)
            self.pdf.cell(self.content_width, 8, "No se detectaron vulnerabilidades.", 0, 1, 'L')
            return
        
        grupos = {}
        for v in vulnerabilidades:
            if not isinstance(v, dict):
                continue
            p = str(v.get('puerto', 'N/A'))
            grupos.setdefault(p, []).append(v)
        
        puertos_orden = []
        for k in grupos.keys():
            try:
                puertos_orden.append((int(k), k))
            except:
                puertos_orden.append((0, k))
        puertos_orden.sort(key=lambda x: x[0])
        
        for _, puerto in puertos_orden[:15]:
            vulns = grupos.get(puerto, [])
            if not vulns:
                continue
            max_sev = 'BAJA'
            max_val = -1
            for v in vulns:
                s = str(v.get('severidad', 'BAJA'))
                val = SEVERITY_LEVELS.get(s, {}).get('valor', 0)
                if val > max_val:
                    max_val = val
                    max_sev = s
            color = self.colors.get(max_sev, self.colors['BAJA'])
            servicio_txt = str(vulns[0].get('servicio', ''))
            titulo = f"Puerto {puerto} - {servicio_txt}" if servicio_txt else f"Puerto {puerto}"
            titulos = [str(v.get('titulo', '')).strip() for v in vulns if v.get('titulo')]
            texto_resumen = "\n".join([f"- {t[:120]}" for t in titulos])
            desc_base = str(vulns[0].get('descripcion', '')).strip()
            explicacion = desc_base[:160] if desc_base else ''
            cuerpo = f"Severidad {max_sev}." + (f" {explicacion}" if explicacion else "")
            if texto_resumen:
                cuerpo += f"\n{texto_resumen}"

            cuerpo_texto = self._safe_text(cuerpo)
            estimado = self._calc_multicell_height(cuerpo_texto, self.content_width - 10, 4) + 24
            self._ensure_space(estimado)
            y0 = self.pdf.get_y()
            bw = self.pdf.get_string_width(max_sev) + 6
            self.pdf.set_fill_color(*color)
            self.pdf.rect(self.margin_left + 8, y0 + 3, bw, 6, 'F')
            self.pdf.set_font("Arial", "B", 7)
            self.pdf.set_text_color(255, 255, 255)
            self.pdf.set_xy(self.margin_left + 8, y0 + 3)
            self.pdf.cell(bw, 6, max_sev, 0, 0, 'C')
            self.pdf.set_font("Arial", "", 7)
            self.pdf.set_text_color(*self.colors['secondary'])
            self.pdf.set_xy(self.margin_left + 8 + bw + 3, y0 + 3)
            self.pdf.cell(40, 6, f"Puerto: {puerto}", 0, 0, 'L')
            self.pdf.set_font("Arial", "B", 10)
            self.pdf.set_text_color(*self.colors['text'])
            self.pdf.set_xy(self.margin_left + 8, y0 + 11)
            self.pdf.cell(self.content_width - 10, 6, self._safe_text(titulo[:60]), 0, 1, 'L')
            self.pdf.set_font("Arial", "", 8)
            self.pdf.set_text_color(*self.colors['secondary'])
            self.pdf.set_x(self.margin_left + 8)
            self.pdf.multi_cell(self.content_width - 10, 4, cuerpo_texto)
            y1 = self.pdf.get_y()
            self.pdf.set_fill_color(*color)
            self.pdf.rect(self.margin_left, y0, 5, max(20, y1 - y0 + 2), 'F')
            self.pdf.set_draw_color(230, 230, 230)
            self.pdf.set_line_width(0.2)
            self.pdf.rect(self.margin_left, y0, self.content_width, max(20, y1 - y0 + 2), 'D')
            self.pdf.set_y(y1 + 3)
        self.pdf.ln(self.section_gap)

    def _generar_recomendaciones(self, vulnerabilidades):
        """Recomendaciones con diseño de checklist."""
        self._draw_section_title("Recomendaciones de Seguridad", "")
        
        self.pdf.set_font("Arial", "", 10)
        self.pdf.set_text_color(*self.colors['text'])
        
        recomendaciones = [
            ("Actualización de Sistemas", "Mantener todos los sistemas operativos y software actualizados con los últimos parches de seguridad."),
            ("Gestión de Servicios", "Deshabilitar servicios innecesarios y cerrar puertos que no sean esenciales para la operación."),
            ("Autenticación Fuerte", "Implementar autenticación multifactor (MFA) en todos los servicios críticos."),
            ("Control de Acceso", "Restringir acceso remoto mediante VPN y aplicar principio de mínimo privilegio."),
            ("Monitoreo Continuo", "Establecer monitoreo activo de logs y sistema de alertas para detectar actividad sospechosa."),
            ("Escaneos Regulares", "Realizar escaneos de vulnerabilidades de forma periódica (mensual o trimestral)."),
            ("Respaldo de Datos", "Implementar estrategia de respaldo 3-2-1 y probar restauraciones regularmente."),
            ("Capacitación", "Entrenar al personal en mejores prácticas de seguridad y concientización sobre amenazas.")
        ]
        
        for i, (titulo, descripcion) in enumerate(recomendaciones):
            self._ensure_space(12)
            current_y = self.pdf.get_y()
            
            # Checkbox decorativo
            self.pdf.set_draw_color(*self.colors['accent'])
            self.pdf.set_line_width(0.5)
            self.pdf.rect(self.margin_left, current_y + 1, 4, 4, 'D')
            
            # Número
            self.pdf.set_font("Arial", "B", 9)
            self.pdf.set_text_color(*self.colors['primary'])
            self.pdf.set_xy(self.margin_left + 6, current_y)
            self.pdf.cell(8, 6, f"{i+1}.", 0, 0, 'L')
            
            # Título
            self.pdf.set_font("Arial", "B", 10)
            self.pdf.set_text_color(*self.colors['text'])
            self.pdf.set_xy(self.margin_left + 12, current_y)
            self.pdf.cell(self.content_width - 12, 6, titulo, 0, 1, 'L')
            
            # Descripción
            self.pdf.set_font("Arial", "", 9)
            self.pdf.set_text_color(*self.colors['secondary'])
            self.pdf.set_x(self.margin_left + 12)
            self.pdf.multi_cell(self.content_width - 12, 4, descripcion)
            
            self.pdf.ln(2)
        
        # Nota final
        self.pdf.ln(5)
        self.pdf.set_fill_color(*self.colors['background'])
        note_y = self.pdf.get_y()
        self.pdf.rect(self.margin_left, note_y, self.content_width, 15, 'F')
        
        self.pdf.set_font("Arial", "I", 8)
        self.pdf.set_text_color(*self.colors['secondary'])
        self.pdf.set_xy(self.margin_left + 3, note_y + 3)
        self.pdf.multi_cell(self.content_width - 6, 4, 
                        "Nota: Este reporte es una evaluación técnica automatizada. "
                        "Se recomienda realizar un análisis manual adicional por parte de "
                        "expertos en seguridad para validar y priorizar los hallazgos.")
        self.pdf.ln(self.section_gap)
