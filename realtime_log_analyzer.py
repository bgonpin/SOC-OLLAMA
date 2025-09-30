#!/usr/bin/env python3
"""
Analizador de Logs en Tiempo Real - SOC OLLAMA
Analizador de logs del sistema con detección de anomalías usando IA en tiempo real

Author: Nito
"""

import time
import os
import json
import yaml
import sys
from datetime import datetime
import requests
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                               QHBoxLayout, QPushButton, QTextEdit, QProgressBar,
                               QLabel, QTabWidget, QListWidget, QListWidgetItem,
                               QSplitter, QFrame, QStatusBar, QMessageBox)
from PySide6.QtCore import QThread, Signal, QTimer, Qt
from PySide6.QtGui import QFont, QIcon, QColor, QPalette

# Cargar configuración
with open('config.yml') as f:
    config = yaml.safe_load(f)

LOG_SOURCES_CONFIG = config['log_sources']
MODEL = config['model']['name']
BATCH_SIZE = config['anomaly_detection']['batch_size']
COOLDOWN = config['anomaly_detection']['cooldown_seconds']
ALERTS_DIR = config['output']['alerts_dir']

os.makedirs(ALERTS_DIR, exist_ok=True)

# Cargar prompt
with open('prompt_template.txt', 'r') as f:
    PROMPT_TEMPLATE = f.read()

def tail_f(filepath):
    """Generador que simula 'tail -f'."""
    with open(filepath, 'r') as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if line:
                yield line.strip()
            else:
                time.sleep(0.5)

def get_log_files():
    """Obtiene automáticamente todos los archivos de log en /var/log/ incluyendo subcarpetas"""
    log_dirs = ["/var/log"]  # Directorios base donde buscar logs
    log_files = []

    try:
        # Buscar en múltiples directorios de logs comunes
        search_dirs = ["/var/log"]

        # Agregar otros directorios comunes de logs si existen
        common_log_dirs = ["/var/log/apt", "/var/log/cups", "/var/log/mysql", "/var/log/apache2", "/var/log/nginx"]
        for log_dir in common_log_dirs:
            if os.path.exists(log_dir) and os.path.isdir(log_dir):
                search_dirs.append(log_dir)

        # Buscar archivos de log en todos los directorios
        for current_dir in search_dirs:
            for root, dirs, files in os.walk(current_dir):
                for filename in files:
                    # Buscar archivos que terminen en .log o sean archivos de log comunes
                    if (filename.endswith('.log') or
                        filename in ['auth.log', 'syslog', 'kern.log', 'dmesg', 'messages', 'secure', 'boot.log']):

                        filepath = os.path.join(root, filename)
                        # Verificar que sea un archivo regular y sea legible
                        if os.path.isfile(filepath) and os.access(filepath, os.R_OK):
                            log_files.append(filepath)

        # Eliminar duplicados manteniendo el orden
        seen = set()
        unique_log_files = []
        for filepath in log_files:
            if filepath not in seen:
                seen.add(filepath)
                unique_log_files.append(filepath)

        log_files = unique_log_files

    except Exception as e:
        print(f"[ERROR] Error al buscar archivos de log: {e}")
        # Fallback a algunos logs comunes si hay error
        log_files = ["/var/log/auth.log", "/var/log/syslog"]

    return sorted(log_files)

def multi_tail_f(filepaths):
    """Generador que combina múltiples archivos de log."""
    generators = []
    for filepath in filepaths:
        try:
            gen = tail_f(filepath)
            generators.append((filepath, gen))
        except Exception as e:
            print(f"[WARNING] No se pudo abrir {filepath}: {e}")

    while generators:
        for filepath, gen in generators[:]:  # Usar copia para poder modificar durante iteración
            try:
                line = next(gen)
                if line:
                    yield f"[{filepath}] {line}"
            except StopIteration:
                # Archivo cerrado o terminado
                generators.remove((filepath, gen))
            except Exception as e:
                print(f"[ERROR] Error leyendo {filepath}: {e}")
                generators.remove((filepath, gen))
        time.sleep(0.1)  # Pequeña pausa entre rondas

def send_to_ollama(prompt):
    """Envía el prompt a Ollama usando la API HTTP."""
    try:
        url = "http://localhost:11434/api/generate"
        payload = {
            "model": MODEL,
            "prompt": prompt,
            "stream": False
        }
        response = requests.post(url, json=payload, timeout=config['model']['timeout'])
        response.raise_for_status()
        return response.json().get("response", "").strip()
    except Exception as e:
        print(f"[ERROR] Falló la llamada a Ollama API: {e}")
        return '{"anomalies": []}'

def parse_json_response(response):
    try:
        # Limpiar posibles fragmentos de markdown
        if response.startswith("```json"):
            response = response[7:]
        if response.endswith("```"):
            response = response[:-3]
        return json.loads(response)
    except json.JSONDecodeError:
        print(f"[WARNING] Respuesta no válida de Ollama: {response[:200]}...")
        return {"anomalies": []}

def scan_logs_for_anomalies():
    """Escanea todos los logs en busca de anomalías y devuelve las líneas sospechosas"""
    suspicious_lines = []

    # Obtener todos los archivos de log disponibles
    log_paths = get_log_files()
    print(f"[+] Escaneando {len(log_paths)} archivos de log en busca de anomalías...")

    for log_path in log_paths:
        try:
            print(f"[+] Analizando: {log_path}")
            with open(log_path, 'r') as f:
                lines = f.readlines()

            # Buscar líneas sospechosas en cada archivo - filtros más específicos
            for line in lines:
                line = line.strip()
                if line:
                    # Patrones específicos de seguridad y ataques
                    security_patterns = [
                        "Failed password for", "authentication failure", "invalid user",
                        "illegal user", "POSSIBLE BREAK-IN ATTEMPT", "Failed login",
                        "Connection refused", "SYN flood", "DoS attack", "port scan",
                        "unauthorized access", "intrusion attempt", "suspicious activity",
                        "attack detected", "exploit attempt", "malware detected"
                    ]

                    # Patrones de errores críticos del sistema
                    critical_errors = [
                        "panic", "oops", "segfault", "Segmentation fault",
                        "Out of memory", "Cannot allocate memory", "Call Trace",
                        "kernel panic", "hard lockup", "soft lockup"
                    ]

                    # Patrones de firewall y seguridad de red
                    firewall_patterns = [
                        "UFW BLOCK", "iptables denied", "connection dropped",
                        "SYN flood", "port scan detected", "unusual traffic"
                    ]

                    # Patrones de servicios críticos
                    service_patterns = [
                        "fail2ban ban", "service failed", "daemon crashed",
                        "process terminated unexpectedly", "service not running"
                    ]

                    # Verificar si la línea coincide con patrones reales de anomalías
                    is_suspicious = False
                    for pattern in security_patterns + critical_errors + firewall_patterns + service_patterns:
                        if pattern in line:
                            is_suspicious = True
                            break

                    # Excluir logs normales del sistema que contienen palabras comunes
                    normal_system_logs = [
                        "starting", "started", "stopping", "stopped", "restarting",
                        "loading", "loaded", "mounting", "mounted", "configured",
                        "enabled", "disabled", "activated", "deactivated",
                        "memory map", "BIOS", "CPU", "RAM", "disk", "filesystem",
                        "network interface", "DHCP", "DNS", "NTP"
                    ]

                    is_normal = any(normal in line.lower() for normal in normal_system_logs)

                    if is_suspicious and not is_normal:
                        suspicious_lines.append(f"[{log_path}] {line}")

        except Exception as e:
            print(f"[WARNING] Error al leer {log_path}: {e}")

    return suspicious_lines

class LogAnalyzerThread(QThread):
    """Hilo separado para el análisis de logs"""
    progress_update = Signal(str)
    anomaly_found = Signal(dict)
    scan_complete = Signal(float)
    suspicious_lines_found = Signal(int)

    def __init__(self):
        super().__init__()
        self.running = False

    def run(self):
        self.running = True
        cycle_count = 1

        while self.running:
            self.progress_update.emit(f"[=== CICLO DE ESCANEO #{cycle_count} ===]")

            start_time = time.time()

            # Escanear todos los logs en busca de anomalías
            suspicious_lines = scan_logs_for_anomalies()
            self.suspicious_lines_found.emit(len(suspicious_lines))

            if suspicious_lines:
                self.progress_update.emit(f"\n[!] Encontradas {len(suspicious_lines)} líneas sospechosas")

                # Procesar líneas sospechosas en lotes
                for i in range(0, len(suspicious_lines), BATCH_SIZE):
                    if not self.running:
                        break

                    batch = suspicious_lines[i:i + BATCH_SIZE]
                    log_snippet = "\n".join(batch)
                    prompt = PROMPT_TEMPLATE.replace("{LOG_LINES}", log_snippet)

                    self.progress_update.emit(f"[+] Analizando lote {i//BATCH_SIZE + 1} de {len(suspicious_lines)//BATCH_SIZE + 1} con Ollama...")
                    raw_response = send_to_ollama(prompt)
                    parsed = parse_json_response(raw_response)

                    if parsed.get("anomalies") and len(parsed.get("anomalies", [])) > 0:
                        # Filtrar solo anomalías reales (no vacías)
                        real_anomalies = [a for a in parsed.get("anomalies", []) if a.get('description') and a.get('description') != 'No description']

                        if real_anomalies:
                            alert_file = os.path.join(ALERTS_DIR, f"alert_{int(time.time())}.json")
                            with open(alert_file, 'w') as af:
                                json.dump({"anomalies": real_anomalies}, af, indent=2)

                            # Emitir cada anomalía encontrada
                            for anomaly in real_anomalies:
                                self.anomaly_found.emit(anomaly)

                            self.progress_update.emit(f"[!] Anomalías REALES detectadas y guardadas en: {alert_file}")
                        else:
                            self.progress_update.emit(f"[~] Solo se encontraron anomalías menores o logs normales en este lote")
                    else:
                        self.progress_update.emit(f"[✓] Lote {i//BATCH_SIZE + 1}: No se detectaron anomalías reales")
            else:
                self.progress_update.emit("\n[✓] No se encontraron líneas sospechosas en este ciclo")

            # Calcular tiempo de escaneo
            scan_time = time.time() - start_time
            self.scan_complete.emit(scan_time)

            # Esperar 15 segundos antes del próximo ciclo
            if self.running:
                if cycle_count % 10 == 0:  # Cada 10 ciclos mostrar progreso
                    self.progress_update.emit(f"[+] Completados {cycle_count} ciclos de escaneo")

                self.progress_update.emit(f"[+] Esperando {COOLDOWN} segundos antes del próximo escaneo...")

                # Usar QThread.sleep en lugar de time.sleep para ser compatible con Qt
                for i in range(COOLDOWN):
                    if not self.running:
                        break
                    self.msleep(1000)  # Dormir 1 segundo por iteración

                cycle_count += 1

    def stop(self):
        self.running = False

class MainWindow(QMainWindow):
    """Ventana principal de la aplicación"""

    def __init__(self):
        super().__init__()
        self.analyzer_thread = None
        self.setup_ui()
        self.setup_dark_theme()

    def setup_ui(self):
        """Configurar la interfaz de usuario"""
        self.setWindowTitle("Analizador de Logs con IA - SOC OLLAMA")
        self.setGeometry(100, 100, 1200, 800)

        # Widget central
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        # Layout principal
        layout = QVBoxLayout(central_widget)

        # Crear barra de herramientas
        self.create_toolbar()

        # Crear área de pestañas
        self.tab_widget = QTabWidget()

        # Pestaña de análisis
        self.analysis_tab = self.create_analysis_tab()
        self.tab_widget.addTab(self.analysis_tab, "Análisis")

        # Pestaña de anomalías
        self.anomalies_tab = self.create_anomalies_tab()
        self.tab_widget.addTab(self.anomalies_tab, "Anomalías")

        # Pestaña de configuración
        self.config_tab = self.create_config_tab()
        self.tab_widget.addTab(self.config_tab, "Configuración")

        layout.addWidget(self.tab_widget)

        # Crear barra de estado
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Sistema listo para analizar logs")

        # Timer para actualizar información
        self.timer = QTimer()
        self.timer.timeout.connect(self.update_info)
        self.timer.start(1000)  # Actualizar cada segundo

    def create_toolbar(self):
        """Crear barra de herramientas"""
        toolbar = self.addToolBar("Control")

        # Botón iniciar
        self.start_btn = QPushButton("▶ Iniciar Análisis")
        self.start_btn.clicked.connect(self.start_analysis)
        self.start_btn.setStyleSheet("""
            QPushButton {
                background-color: #4CAF50;
                color: white;
                border: none;
                padding: 10px 20px;
                font-size: 14px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #45a049;
            }
        """)
        toolbar.addWidget(self.start_btn)

        # Botón detener
        self.stop_btn = QPushButton("⏹ Detener")
        self.stop_btn.clicked.connect(self.stop_analysis)
        self.stop_btn.setEnabled(False)
        self.stop_btn.setStyleSheet("""
            QPushButton {
                background-color: #f44336;
                color: white;
                border: none;
                padding: 10px 20px;
                font-size: 14px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #da190b;
            }
        """)
        toolbar.addWidget(self.stop_btn)

        toolbar.addSeparator()

        # Información de estado
        self.status_label = QLabel("Estado: Detenido")
        toolbar.addWidget(self.status_label)

    def create_analysis_tab(self):
        """Crear pestaña de análisis"""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        # Información del sistema
        info_frame = QFrame()
        info_frame.setFrameStyle(QFrame.Box)
        info_layout = QVBoxLayout(info_frame)

        self.info_text = QTextEdit()
        self.info_text.setMaximumHeight(150)
        self.info_text.setFont(QFont("Consolas", 10))
        info_layout.addWidget(QLabel("Información del Sistema:"))
        info_layout.addWidget(self.info_text)

        layout.addWidget(info_frame)

        # Área de logs
        logs_frame = QFrame()
        logs_frame.setFrameStyle(QFrame.Box)
        logs_layout = QVBoxLayout(logs_frame)

        self.log_text = QTextEdit()
        self.log_text.setFont(QFont("Consolas", 9))
        logs_layout.addWidget(QLabel("Logs de Actividad:"))
        logs_layout.addWidget(self.log_text)

        layout.addWidget(logs_frame)

        # Barra de progreso
        progress_layout = QHBoxLayout()
        progress_layout.addWidget(QLabel("Progreso:"))

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        progress_layout.addWidget(self.progress_bar)

        self.progress_label = QLabel("0%")
        progress_layout.addWidget(self.progress_label)

        layout.addLayout(progress_layout)

        return tab

    def create_anomalies_tab(self):
        """Crear pestaña de anomalías"""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        # Lista de anomalías
        anomalies_layout = QVBoxLayout()

        self.anomalies_list = QListWidget()
        self.anomalies_list.setFont(QFont("Consolas", 10))
        self.anomalies_list.setStyleSheet("""
            QListWidget {
                border: 3px solid #4a90e2;
                border-radius: 10px;
                background-color: #0f1419;
                color: #ffffff;
                alternate-background-color: #1a2332;
            }
            QListWidget::item {
                padding: 12px;
                border-bottom: 2px solid #2c3e50;
                background-color: #1e1e1e;
                color: #ffffff;
                margin: 2px;
                border-radius: 5px;
            }
            QListWidget::item:hover {
                background-color: #2c3e50;
                color: #ffffff;
            }
            QListWidget::item:selected {
                background-color: #4a90e2;
                color: #ffffff;
                border: 2px solid #5ba0f2;
            }
        """)
        anomalies_label = QLabel("Anomalías Detectadas:")
        anomalies_label.setStyleSheet("""
            QLabel {
                color: #ffffff;
                font-size: 16px;
                font-weight: bold;
                background-color: #1e3a8a;
                padding: 8px 12px;
                border-radius: 6px;
                margin-bottom: 5px;
            }
        """)
        anomalies_layout.addWidget(anomalies_label)
        anomalies_layout.addWidget(self.anomalies_list)

        # Detalle de anomalía seleccionada
        detail_layout = QVBoxLayout()

        self.anomaly_detail = QTextEdit()
        self.anomaly_detail.setFont(QFont("Consolas", 9))
        self.anomaly_detail.setPlaceholderText("Selecciona una anomalía para ver detalles...")
        detail_layout.addWidget(QLabel("Detalle de Anomalía:"))
        detail_layout.addWidget(self.anomaly_detail)

        # Crear splitter para dividir la vista
        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.anomalies_list)
        splitter.addWidget(self.anomaly_detail)
        splitter.setSizes([400, 200])

        layout.addWidget(splitter)

        # Conectar señal de selección
        self.anomalies_list.itemClicked.connect(self.show_anomaly_detail)

        return tab

    def create_config_tab(self):
        """Crear pestaña de configuración"""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.config_text = QTextEdit()
        self.config_text.setFont(QFont("Consolas", 10))

        # Cargar configuración actual
        try:
            with open('config.yml', 'r') as f:
                config_content = f.read()
            self.config_text.setText(config_content)
        except:
            self.config_text.setText("Error al cargar configuración")

        layout.addWidget(QLabel("Archivo de Configuración (config.yml):"))
        layout.addWidget(self.config_text)

        return tab

    def setup_dark_theme(self):
        """Configurar tema oscuro"""
        self.setStyleSheet("""
            QMainWindow {
                background-color: #2b2b2b;
                color: #ffffff;
            }
            QWidget {
                background-color: #2b2b2b;
                color: #ffffff;
            }
            QTextEdit {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 1px solid #555;
            }
            QListWidget {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 1px solid #555;
            }
            QProgressBar {
                text-align: center;
            }
            QTabWidget::pane {
                border: 1px solid #555;
                background-color: #2b2b2b;
            }
            QTabBar::tab {
                background-color: #3c3c3c;
                color: #ffffff;
                padding: 8px 16px;
                border: 1px solid #555;
            }
            QTabBar::tab:selected {
                background-color: #4CAF50;
            }
            QFrame {
                border: 1px solid #555;
            }
        """)

    def start_analysis(self):
        """Iniciar análisis de logs"""
        if self.analyzer_thread and self.analyzer_thread.isRunning():
            QMessageBox.warning(self, "Análisis en Curso", "Ya hay un análisis en ejecución.")
            return

        # Crear nuevo hilo de análisis
        self.analyzer_thread = LogAnalyzerThread()

        # Conectar señales
        self.analyzer_thread.progress_update.connect(self.update_log)
        self.analyzer_thread.anomaly_found.connect(self.add_anomaly)
        self.analyzer_thread.scan_complete.connect(self.scan_finished)
        self.analyzer_thread.suspicious_lines_found.connect(self.update_suspicious_count)

        # Actualizar controles
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status_label.setText("Estado: Analizando...")

        # Limpiar áreas
        self.log_text.clear()
        self.anomalies_list.clear()
        self.anomaly_detail.clear()
        self.progress_bar.setValue(0)

        # Iniciar análisis
        self.analyzer_thread.start()

        # Mostrar información inicial
        self.info_text.setText(f"""
Modelo: {MODEL}
Cooldown: {COOLDOWN} segundos
Batch Size: {BATCH_SIZE}
Directorio de Alertas: {ALERTS_DIR}
Hora de Inicio: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        """.strip())

    def stop_analysis(self):
        """Detener análisis de logs"""
        if self.analyzer_thread:
            self.analyzer_thread.stop()

        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_label.setText("Estado: Detenido")
        self.progress_bar.setValue(0)

    def update_log(self, message):
        """Actualizar área de logs"""
        self.log_text.append(message)

        # Auto-scroll al final
        cursor = self.log_text.textCursor()
        cursor.movePosition(cursor.End)
        self.log_text.setTextCursor(cursor)

    def add_anomaly(self, anomaly):
        """Agregar anomalía a la lista"""
        description = anomaly.get('description', 'Sin descripción')
        severity = anomaly.get('severity', 'Desconocida')
        source = anomaly.get('source', 'No especificado')

        # Crear ítem con colores según severidad
        item = QListWidgetItem(f"🔍 {description[:50]}...   {severity}   {source}")
        item.setData(Qt.UserRole, anomaly)

        if severity.lower() == 'alta':
            item.setBackground(QColor("#ff4444"))
        elif severity.lower() == 'media':
            item.setBackground(QColor("#ff8800"))
        else:
            item.setBackground(QColor("#4444ff"))

        self.anomalies_list.addItem(item)

    def show_anomaly_detail(self, item):
        """Mostrar detalle de anomalía seleccionada"""
        anomaly = item.data(Qt.UserRole)
        if anomaly:
            detail_text = f"""
🔍 Descripción: {anomaly.get('description', 'N/A')}
📊 Severidad: {anomaly.get('severity', 'N/A')}
📁 Archivo Fuente: {anomaly.get('source', 'N/A')}
⏰ Timestamp: {anomaly.get('timestamp', 'N/A')}

💡 Recomendaciones:
{anomaly.get('recommendations', 'No hay recomendaciones específicas')}

📋 Datos Completos:
{json.dumps(anomaly, indent=2)}
            """.strip()

            self.anomaly_detail.setText(detail_text)

    def scan_finished(self, scan_time):
        """Manejador de escaneo completado"""
        self.progress_bar.setValue(100)
        self.progress_label.setText("100%")
        self.update_log(f"[+] Escaneo completado en {scan_time:.2f} segundos")

    def update_suspicious_count(self, count):
        """Actualizar contador de líneas sospechosas"""
        self.update_log(f"[!] Encontradas {count} líneas sospechosas")

    def update_info(self):
        """Actualizar información periódicamente"""
        if self.analyzer_thread and self.analyzer_thread.isRunning():
            # Actualizar barra de progreso basada en el ciclo de cooldown
            elapsed = time.time() % COOLDOWN
            progress = int((elapsed / COOLDOWN) * 100)
            self.progress_bar.setValue(progress)
            self.progress_label.setText(f"{progress}%")

def main():
    """Función principal para modo consola (fallback)"""
    print("[+] Iniciando analizador de logs con modo de escaneo completo")
    print(f"[+] Modelo: {MODEL}")
    print(f"[+] Cooldown entre escaneos: {COOLDOWN}s")
    print("[+] El sistema escaneará todos los logs, analizará anomalías y luego esperará 15 segundos")
    print("[+] Para usar la interfaz gráfica, ejecuta: python gui_log_analyzer.py")

    cycle_count = 1

    while True:
        print(f"\n[=== CICLO DE ESCANEO #{cycle_count} ===]")
        start_time = time.time()

        # Escanear todos los logs en busca de anomalías
        suspicious_lines = scan_logs_for_anomalies()

        if suspicious_lines:
            print(f"\n[!] Encontradas {len(suspicious_lines)} líneas sospechosas")

            # Procesar líneas sospechosas en lotes
            for i in range(0, len(suspicious_lines), BATCH_SIZE):
                batch = suspicious_lines[i:i + BATCH_SIZE]
                log_snippet = "\n".join(batch)
                prompt = PROMPT_TEMPLATE.replace("{LOG_LINES}", log_snippet)

                print(f"[+] Analizando lote {i//BATCH_SIZE + 1} de {len(suspicious_lines)//BATCH_SIZE + 1} con Ollama...")
                raw_response = send_to_ollama(prompt)
                parsed = parse_json_response(raw_response)

                if parsed.get("anomalies") and len(parsed.get("anomalies", [])) > 0:
                    # Filtrar solo anomalías reales (no vacías)
                    real_anomalies = [a for a in parsed.get("anomalies", []) if a.get('description') and a.get('description') != 'No description']

                    if real_anomalies:
                        alert_file = os.path.join(ALERTS_DIR, f"alert_{int(time.time())}.json")
                        with open(alert_file, 'w') as af:
                            json.dump({"anomalies": real_anomalies}, af, indent=2)
                        print(f"[!] Anomalías REALES detectadas y guardadas en: {alert_file}")

                        # Mostrar descripción de anomalías encontradas
                        for i, anomaly in enumerate(real_anomalies, 1):
                            print(f"    🔍 Anomalía #{i}: {anomaly.get('description', 'Sin descripción')}")
                            print(f"    📊 Severidad: {anomaly.get('severity', 'Desconocida')}")
                            if anomaly.get('recommendations'):
                                print(f"    💡 Recomendaciones: {anomaly.get('recommendations')}")
                            print(f"    📁 Archivo: {anomaly.get('source', 'No especificado')}")
                    else:
                        print(f"[~] Solo se encontraron anomalías menores o logs normales en este lote")
                else:
                    print(f"[✓] Lote {i//BATCH_SIZE + 1}: No se detectaron anomalías reales")
        else:
            print("\n[✓] No se encontraron líneas sospechosas en este ciclo")

        # Calcular tiempo de escaneo
        scan_time = time.time() - start_time
        print(f"[+] Escaneo completado en {scan_time:.2f} segundos")

        # Esperar 15 segundos antes del próximo ciclo
        if cycle_count % 10 == 0:  # Cada 10 ciclos mostrar progreso
            print(f"[+] Completados {cycle_count} ciclos de escaneo")

        print(f"[+] Esperando {COOLDOWN} segundos antes del próximo escaneo...")
        time.sleep(COOLDOWN)
        cycle_count += 1

def gui_main():
    """Función principal para modo gráfico"""
    app = QApplication(sys.argv)

    # Configurar aplicación
    app.setApplicationName("SOC OLLAMA Log Analyzer")
    app.setApplicationVersion("1.0")
    app.setOrganizationName("SOC OLLAMA")

    # Crear ventana principal
    window = MainWindow()
    window.show()

    # Ejecutar aplicación
    sys.exit(app.exec())

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--gui":
        gui_main()
    else:
        main()
