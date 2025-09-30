#!/usr/bin/env python3
"""
Analizador de Logs con Interfaz Gráfica - SOC OLLAMA
Interfaz gráfica moderna usando PySide6 para análisis de logs con IA

Author: Nito
"""

import time
import os
import json
import yaml
import sys
import hashlib
from datetime import datetime
import requests
from alert_formatter import AlertFormatter
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, OperationFailure
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                               QHBoxLayout, QPushButton, QTextEdit,
                               QLabel, QTabWidget, QListWidget, QListWidgetItem,
                               QSplitter, QFrame, QStatusBar, QMessageBox,
                               QMenuBar, QToolBar, QFileDialog, QComboBox,
                               QLineEdit, QDateEdit)
from PySide6.QtCore import QThread, Signal, QTimer, Qt, QSize, QDate
from PySide6.QtGui import QFont, QIcon, QColor, QPalette, QAction, QTextCursor

# Cargar configuración
with open('config.yml') as f:
    config = yaml.safe_load(f)

LOG_SOURCES_CONFIG = config['log_sources']
MODEL = config['model']['name']
BATCH_SIZE = config['anomaly_detection']['batch_size']
COOLDOWN = config['anomaly_detection']['cooldown_seconds']
ALERTS_DIR = config['output']['alerts_dir']
MONGODB_CONFIG = config['output']['mongodb']

os.makedirs(ALERTS_DIR, exist_ok=True)

# Cargar prompt
with open('prompt_template.txt', 'r') as f:
    PROMPT_TEMPLATE = f.read()

class MongoDBHandler:
    """Manejador de conexiones MongoDB"""

    def __init__(self, config):
        self.config = config
        self.client = None
        self.db = None
        self.collection = None
        self.connected = False

    def connect(self):
        """Conectar a MongoDB"""
        try:
            # Construir URI de conexión
            host = self.config['host']
            port = self.config['port']
            database = self.config['database']
            collection_name = self.config['collection']
            username = self.config.get('username', '')
            password = self.config.get('password', '')

            if username and password:
                uri = f"mongodb://{username}:{password}@{host}:{port}/{database}"
            else:
                uri = f"mongodb://{host}:{port}/{database}"

            # Conectar a MongoDB
            self.client = MongoClient(uri, serverSelectionTimeoutMS=5000)
            self.db = self.client[database]
            self.collection = self.db[collection_name]

            # Probar conexión
            self.client.admin.command('ping')
            self.connected = True
            return True

        except ConnectionFailure as e:
            print(f"[ERROR] Falló la conexión a MongoDB: {e}")
            return False
        except Exception as e:
            print(f"[ERROR] Error inesperado conectando a MongoDB: {e}")
            return False

    def save_log_line(self, log_line, anomaly_data=None):
        """Guardar línea de log en MongoDB con hash SHA512 como _id"""
        if not self.connected:
            return False

        try:
            # Calcular hash SHA512 de la línea de log
            log_hash = hashlib.sha512(log_line.encode('utf-8')).hexdigest()

            # Crear documento
            document = {
                '_id': log_hash,
                'log_line': log_line,
                'timestamp': datetime.now(),
                'processed': True
            }

            # Agregar datos de anomalía si existen
            if anomaly_data:
                document.update(anomaly_data)

            # Insertar o actualizar documento
            result = self.collection.replace_one(
                {'_id': log_hash},
                document,
                upsert=True
            )

            return result.acknowledged

        except Exception as e:
            print(f"[ERROR] Error guardando en MongoDB: {e}")
            return False

    def save_anomalies_batch(self, anomalies_list):
        """Guardar múltiples anomalías en MongoDB"""
        if not self.connected:
            return False

        try:
            # Crear documentos para cada anomalía
            documents = []
            for anomaly in anomalies_list:
                # Crear documento con estructura requerida
                document = {
                    'timestamp': datetime.now(),
                    'anomaly_detected': True,
                    'description': anomaly.get('description', ''),
                    'severity': anomaly.get('severity', 'unknown'),
                    'priority': anomaly.get('priority', 'MEDIA'),
                    'service': anomaly.get('service', 'unknown'),
                    'event_type': anomaly.get('event_type', 'unknown'),
                    'raw_log_lines': anomaly.get('raw_log_lines', []),
                    'analysis_timestamp': datetime.now(),
                    'processed': True
                }
                documents.append(document)

            if documents:
                # Insertar documentos
                result = self.collection.insert_many(documents)
                return len(result.inserted_ids) > 0

            return True

        except Exception as e:
            print(f"[ERROR] Error guardando anomalías en MongoDB: {e}")
            return False

    def close(self):
        """Cerrar conexión MongoDB"""
        if self.client:
            self.client.close()
            self.connected = False

    def load_anomalies(self, limit=100, filters=None, sort_by="timestamp", sort_order=-1):
        """Cargar anomalías históricas desde MongoDB"""
        if not self.connected:
            return []

        try:
            # Construir query de filtros
            query = {}
            if filters:
                if 'severity' in filters and filters['severity']:
                    query['severity'] = filters['severity']
                if 'priority' in filters and filters['priority']:
                    query['priority'] = filters['priority']
                if 'service' in filters and filters['service']:
                    query['service'] = filters['service']
                if 'event_type' in filters and filters['event_type']:
                    query['event_type'] = filters['event_type']
                if 'date_from' in filters and filters['date_from']:
                    query['timestamp'] = {'$gte': filters['date_from']}
                if 'date_to' in filters and filters['date_to']:
                    if 'timestamp' not in query:
                        query['timestamp'] = {}
                    query['timestamp']['$lte'] = filters['date_to']
                if 'description' in filters and filters['description']:
                    query['description'] = {'$regex': filters['description'], '$options': 'i'}

            # Construir ordenamiento
            sort_criteria = [(sort_by, sort_order)]

            # Ejecutar consulta
            cursor = self.collection.find(query).sort(sort_criteria).limit(limit)

            # Convertir documentos a formato de anomalías
            anomalies = []
            for doc in cursor:
                # Convertir ObjectId a string para serialización
                if '_id' in doc:
                    doc['_id'] = str(doc['_id'])

                # Crear estructura de anomalía compatible con el formato existente
                anomaly = {
                    'description': doc.get('description', ''),
                    'severity': doc.get('severity', 'unknown'),
                    'priority': doc.get('priority', 'MEDIA'),
                    'service': doc.get('service', 'unknown'),
                    'event_type': doc.get('event_type', 'unknown'),
                    'raw_log_lines': doc.get('raw_log_lines', []),
                    'timestamp': doc.get('timestamp', ''),
                    'analysis_timestamp': doc.get('analysis_timestamp', ''),
                    'batch_analysis_timestamp': doc.get('batch_analysis_timestamp', ''),
                    'analysis_cycle': doc.get('analysis_cycle', 0),
                    'lines_involved_count': doc.get('lines_involved_count', 0),
                    'mongodb_id': doc.get('_id', '')
                }
                anomalies.append(anomaly)

            return anomalies

        except Exception as e:
            print(f"[ERROR] Error cargando anomalías de MongoDB: {e}")
            return []

    def get_anomalies_stats(self):
        """Obtener estadísticas de anomalías en MongoDB"""
        if not self.connected:
            return {}

        try:
            # Contar total de anomalías
            total_anomalies = self.collection.count_documents({})

            # Contar por severidad
            severity_stats = list(self.collection.aggregate([
                {'$group': {'_id': '$severity', 'count': {'$sum': 1}}},
                {'$sort': {'count': -1}}
            ]))

            # Contar por prioridad
            priority_stats = list(self.collection.aggregate([
                {'$group': {'_id': '$priority', 'count': {'$sum': 1}}},
                {'$sort': {'count': -1}}
            ]))

            # Contar por servicio
            service_stats = list(self.collection.aggregate([
                {'$group': {'_id': '$service', 'count': {'$sum': 1}}},
                {'$sort': {'count': -1}}
            ]))

            # Obtener rango de fechas
            date_range = list(self.collection.aggregate([
                {'$group': {
                    '_id': None,
                    'first_date': {'$min': '$timestamp'},
                    'last_date': {'$max': '$timestamp'}
                }}
            ]))

            return {
                'total_anomalies': total_anomalies,
                'severity_stats': severity_stats,
                'priority_stats': priority_stats,
                'service_stats': service_stats,
                'date_range': date_range[0] if date_range else {}
            }

        except Exception as e:
            print(f"[ERROR] Error obteniendo estadísticas de MongoDB: {e}")
            return {}

    def get_distinct_values(self, field):
        """Obtener valores únicos para un campo específico"""
        if not self.connected:
            return []

        try:
            values = self.collection.distinct(field)
            return sorted([v for v in values if v])  # Filtrar valores vacíos y ordenar
        except Exception as e:
            print(f"[ERROR] Error obteniendo valores únicos para {field}: {e}")
            return []

class LogAnalyzerThread(QThread):
    """Hilo separado para el análisis de logs"""
    progress_update = Signal(str)
    anomaly_found = Signal(dict)
    scan_complete = Signal(float)
    suspicious_lines_found = Signal(int)

    def __init__(self):
        super().__init__()
        self.running = False
        self.mongodb = None

    def run(self):
        self.running = True
        cycle_count = 1

        while self.running:
            self.progress_update.emit(f"[=== CICLO DE ESCANEO #{cycle_count} ===]")

            start_time = time.time()

            # Escanear todos los logs en busca de anomalías
            suspicious_lines = self.scan_logs_for_anomalies()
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
                    raw_response = self.send_to_ollama(prompt)
                    parsed = self.parse_json_response(raw_response)

                    if parsed.get("anomalies") and len(parsed.get("anomalies", [])) > 0:
                        # Filtrar solo anomalías reales (no vacías)
                        real_anomalies = [a for a in parsed.get("anomalies", []) if a.get('description') and a.get('description') != 'No description']

                        if real_anomalies:
                            # Guardar anomalías en MongoDB con formato mejorado
                            if self.mongodb and self.mongodb.connected:
                                # Crear documentos formateados para MongoDB
                                formatted_anomalies = []
                                for anomaly in real_anomalies:
                                    # Crear documento formateado según requerimientos
                                    formatted_anomaly = {
                                        'description': anomaly.get('description', ''),
                                        'severity': anomaly.get('severity', 'unknown'),
                                        'priority': anomaly.get('priority', 'MEDIA'),
                                        'service': anomaly.get('service', 'unknown'),
                                        'event_type': anomaly.get('event_type', 'unknown'),
                                        'raw_log_lines': batch,  # Incluir las líneas involucradas
                                        'batch_analysis_timestamp': datetime.now(),
                                        'analysis_cycle': cycle_count,
                                        'lines_involved_count': len(batch),
                                        'processed': True
                                    }
                                    formatted_anomalies.append(formatted_anomaly)

                                # Guardar en MongoDB
                                success = self.mongodb.save_anomalies_batch(formatted_anomalies)
                                if success:
                                    self.progress_update.emit(f"[+] Anomalías guardadas en MongoDB: {len(formatted_anomalies)} documentos")
                                else:
                                    self.progress_update.emit(f"[WARNING] Error guardando anomalías en MongoDB")

                            # También guardar archivo JSON como respaldo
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

    def get_log_files(self):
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

    def scan_logs_for_anomalies(self):
        """Escanea todos los logs en busca de anomalías procesando línea a línea eficientemente"""
        suspicious_lines = []
        processed_hashes = set()  # Para evitar duplicados en la misma sesión
        total_lines_processed = 0
        files_processed = 0

        # Obtener todos los archivos de log disponibles
        log_paths = self.get_log_files()
        self.progress_update.emit(f"[+] Procesando {len(log_paths)} archivos de log línea a línea...")

        # Definir patrones de anomalías (optimizados)
        anomaly_patterns = self._get_anomaly_patterns()

        for log_path in log_paths:
            try:
                self.progress_update.emit(f"[+] Procesando: {log_path}")
                lines_in_file = 0

                with open(log_path, 'r', encoding='utf-8', errors='replace') as f:
                    # Procesar línea a línea para eficiencia de memoria
                    for line_number, line in enumerate(f, 1):
                        total_lines_processed += 1
                        lines_in_file += 1

                        # Procesar línea actual
                        processed_line = self._process_log_line(line, log_path, anomaly_patterns)
                        if processed_line:
                            # Verificar si la línea ya está en la lista actual para evitar duplicados inmediatos
                            line_hash = hashlib.sha512(line.strip().encode('utf-8')).hexdigest()
                            if line_hash not in processed_hashes:
                                processed_hashes.add(line_hash)
                                suspicious_lines.append(processed_line)

                                # Guardar línea sospechosa en MongoDB con hash como _id
                                if self.mongodb and self.mongodb.connected:
                                    try:
                                        # Extraer información de la línea procesada
                                        line_parts = processed_line.split('] [')
                                        if len(line_parts) >= 3:
                                            timestamp_part = line_parts[0].strip('[')
                                            category_part = line_parts[1].strip(']')
                                            file_path_part = line_parts[2].split('] ')[0].strip(']')
                                            actual_log_line = '] '.join(line_parts[2:]).strip('] ')

                                            anomaly_data = {
                                                'category': category_part,
                                                'file_path': file_path_part,
                                                'detection_timestamp': datetime.now(),
                                                'suspicious': True
                                            }

                                            # Guardar en MongoDB usando hash de la línea original como _id
                                            self.mongodb.save_log_line(line.strip(), anomaly_data)
                                    except Exception as e:
                                        # No interrumpir el procesamiento si hay error con MongoDB
                                        pass

                        # Reportar progreso cada 1000 líneas para archivos grandes
                        if lines_in_file % 1000 == 0:
                            self.progress_update.emit(f"[+] Procesadas {lines_in_file:,} líneas en {log_path}")

                        # Permitir interrupción del hilo
                        if not self.running:
                            break

                files_processed += 1
                self.progress_update.emit(f"[+] Archivo completado: {lines_in_file:,} líneas procesadas")

            except UnicodeDecodeError as e:
                self.progress_update.emit(f"[WARNING] Error de codificación en {log_path}: {e}")
                # Intentar con diferentes encodings
                suspicious_lines.extend(self._process_file_with_encoding(log_path, anomaly_patterns))
            except PermissionError:
                self.progress_update.emit(f"[WARNING] Permisos insuficientes para {log_path}")
            except Exception as e:
                self.progress_update.emit(f"[WARNING] Error procesando {log_path}: {e}")

        # Reporte final
        self.progress_update.emit(f"[+] Procesamiento completado: {files_processed} archivos, {total_lines_processed:,} líneas analizadas")
        return suspicious_lines

    def _get_anomaly_patterns(self):
        """Obtiene patrones optimizados de anomalías"""
        return {
            'security': [
                "Failed password for", "authentication failure", "invalid user",
                "illegal user", "POSSIBLE BREAK-IN ATTEMPT", "Failed login",
                "Connection refused", "SYN flood", "DoS attack", "port scan",
                "unauthorized access", "intrusion attempt", "suspicious activity",
                "attack detected", "exploit attempt", "malware detected",
                "brute force", "dictionary attack", "ssh attack"
            ],
            'critical_errors': [
                "panic", "oops", "segfault", "Segmentation fault",
                "Out of memory", "Cannot allocate memory", "Call Trace",
                "kernel panic", "hard lockup", "soft lockup",
                "general protection fault", "double fault", "machine check"
            ],
            'firewall': [
                "UFW BLOCK", "iptables denied", "connection dropped",
                "SYN flood", "port scan detected", "unusual traffic",
                "packet dropped", "firewall violation"
            ],
            'services': [
                "fail2ban ban", "service failed", "daemon crashed",
                "process terminated unexpectedly", "service not running",
                "service timeout", "service error", "daemon error"
            ]
        }

    def _process_log_line(self, line, log_path, patterns):
        """Procesa una sola línea de log buscando anomalías"""
        line = line.strip()
        if not line:
            return None

        # Verificar si la línea ya fue procesada anteriormente (evitar duplicados)
        if self.mongodb and self.mongodb.connected:
            line_hash = hashlib.sha512(line.encode('utf-8')).hexdigest()

            # Verificar si ya existe en MongoDB
            if self.mongodb.collection.find_one({'_id': line_hash}):
                return None  # Línea ya procesada, saltar

        # Verificar si la línea coincide con patrones de anomalías
        is_suspicious = False
        matched_category = None

        for category, pattern_list in patterns.items():
            for pattern in pattern_list:
                if pattern in line:
                    is_suspicious = True
                    matched_category = category
                    break
            if is_suspicious:
                break

        if not is_suspicious:
            return None

        # Excluir logs normales del sistema
        normal_keywords = [
            "starting", "started", "stopping", "stopped", "restarting",
            "loading", "loaded", "mounting", "mounted", "configured",
            "enabled", "disabled", "activated", "deactivated",
            "memory map", "BIOS", "CPU", "RAM", "disk", "filesystem",
            "network interface", "DHCP", "DNS", "NTP", "system boot",
            "login successful", "authentication successful", "access granted"
        ]

        is_normal = any(keyword in line.lower() for keyword in normal_keywords)

        if is_normal:
            return None

        # Crear línea procesada con información adicional
        timestamp = datetime.now().strftime('%H:%M:%S')
        return f"[{timestamp}] [{matched_category.upper()}] [{log_path}] {line}"

    def _process_file_with_encoding(self, log_path, patterns):
        """Procesa archivo con diferentes encodings si hay errores de Unicode"""
        suspicious_lines = []
        processed_hashes = set()  # Para evitar duplicados en la misma sesión

        # Lista de encodings comunes para intentar
        encodings = ['utf-8', 'latin-1', 'cp1252', 'utf-16']

        for encoding in encodings:
            try:
                with open(log_path, 'r', encoding=encoding) as f:
                    for line in f:
                        processed_line = self._process_log_line(line, log_path, patterns)
                        if processed_line:
                            # Verificar si la línea ya está en la lista actual para evitar duplicados inmediatos
                            line_hash = hashlib.sha512(line.strip().encode('utf-8')).hexdigest()
                            if line_hash not in processed_hashes:
                                processed_hashes.add(line_hash)
                                suspicious_lines.append(processed_line)
                self.progress_update.emit(f"[+] Archivo procesado exitosamente con encoding {encoding}")
                break
            except UnicodeDecodeError:
                continue
            except Exception as e:
                self.progress_update.emit(f"[WARNING] Error con encoding {encoding}: {e}")
                break

        return suspicious_lines

    def send_to_ollama(self, prompt):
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
            self.progress_update.emit(f"[ERROR] Falló la llamada a Ollama API: {e}")
            return '{"anomalies": []}'

    def parse_json_response(self, response):
        """Parsea la respuesta JSON de Ollama"""
        try:
            # Limpiar posibles fragmentos de markdown
            if response.startswith("```json"):
                response = response[7:]
            if response.endswith("```"):
                response = response[:-3]
            return json.loads(response)
        except json.JSONDecodeError:
            self.progress_update.emit(f"[WARNING] Respuesta no válida de Ollama: {response[:200]}...")
            return {"anomalies": []}

class MainWindow(QMainWindow):
    """Ventana principal de la aplicación"""

    def __init__(self):
        super().__init__()
        self.analyzer_thread = None
        self.setup_ui()
        self.setup_dark_theme()

    def setup_ui(self):
        """Configurar la interfaz de usuario"""
        self.setWindowTitle("🔍 Analizador de Logs con IA - SOC OLLAMA")
        self.setGeometry(100, 100, 1400, 900)

        # Crear menú
        self.create_menu()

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
        self.tab_widget.addTab(self.analysis_tab, "📊 Análisis")

        # Pestaña de anomalías
        self.anomalies_tab = self.create_anomalies_tab()
        self.tab_widget.addTab(self.anomalies_tab, "🚨 Anomalías")

        # Conectar señal de cambio de pestaña para inicializar datos históricos
        self.tab_widget.currentChanged.connect(self.on_tab_changed)

        # Pestaña de configuración
        self.config_tab = self.create_config_tab()
        self.tab_widget.addTab(self.config_tab, "⚙️ Configuración")

        # Pestaña de estadísticas
        self.stats_tab = self.create_stats_tab()
        self.tab_widget.addTab(self.stats_tab, "📈 Estadísticas")

        layout.addWidget(self.tab_widget)

        # Crear barra de estado
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("🟢 Sistema listo para analizar logs")

        # Timer para actualizar información
        self.timer = QTimer()
        self.timer.timeout.connect(self.update_info)
        self.timer.start(1000)  # Actualizar cada segundo

        # Variables para estadísticas
        self.cycle_count = 0
        self.total_anomalies = 0
        self.start_time = None

    def create_menu(self):
        """Crear menú de la aplicación"""
        menubar = self.menuBar()

        # Menú Archivo
        file_menu = menubar.addMenu("📁 Archivo")

        # Acción salir
        exit_action = QAction("❌ Salir", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        # Menú Herramientas
        tools_menu = menubar.addMenu("🔧 Herramientas")

        # Acción ver logs
        view_logs_action = QAction("📋 Ver Logs", self)
        view_logs_action.triggered.connect(lambda: self.tab_widget.setCurrentIndex(0))
        tools_menu.addAction(view_logs_action)

        # Acción ver anomalías
        view_anomalies_action = QAction("🚨 Ver Anomalías", self)
        view_anomalies_action.triggered.connect(lambda: self.tab_widget.setCurrentIndex(1))
        tools_menu.addAction(view_anomalies_action)

        # Menú Ayuda
        help_menu = menubar.addMenu("❓ Ayuda")

        # Acción acerca de
        about_action = QAction("ℹ️ Acerca de", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)

    def create_toolbar(self):
        """Crear barra de herramientas"""
        toolbar = self.addToolBar("Control")
        toolbar.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)

        # Botón iniciar
        self.start_btn = QPushButton("▶ Iniciar Análisis")
        self.start_btn.setIcon(QIcon.fromTheme("media-playback-start"))
        self.start_btn.clicked.connect(self.start_analysis)
        self.start_btn.setStyleSheet("""
            QPushButton {
                background-color: #4CAF50;
                color: white;
                border: none;
                padding: 12px 24px;
                font-size: 14px;
                border-radius: 8px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #45a049;
            }
        """)
        toolbar.addWidget(self.start_btn)

        # Botón detener
        self.stop_btn = QPushButton("⏹ Detener")
        self.stop_btn.setIcon(QIcon.fromTheme("media-playback-stop"))
        self.stop_btn.clicked.connect(self.stop_analysis)
        self.stop_btn.setEnabled(False)
        self.stop_btn.setStyleSheet("""
            QPushButton {
                background-color: #f44336;
                color: white;
                border: none;
                padding: 12px 24px;
                font-size: 14px;
                border-radius: 8px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #da190b;
            }
        """)
        toolbar.addWidget(self.stop_btn)

        toolbar.addSeparator()

        # Información de estado
        self.status_label = QLabel("Estado: 🟢 Detenido")
        self.status_label.setStyleSheet("font-weight: bold; font-size: 12px;")
        toolbar.addWidget(self.status_label)

    def create_analysis_tab(self):
        """Crear pestaña de análisis"""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        # Información del sistema
        info_frame = QFrame()
        info_frame.setFrameStyle(QFrame.Box)
        info_frame.setLineWidth(2)
        info_layout = QVBoxLayout(info_frame)

        self.info_text = QTextEdit()
        self.info_text.setMaximumHeight(180)
        self.info_text.setFont(QFont("JetBrains Mono", 10))
        info_layout.addWidget(QLabel("📋 Información del Sistema:"))
        info_layout.addWidget(self.info_text)

        layout.addWidget(info_frame)

        # Área de logs en tiempo real
        logs_frame = QFrame()
        logs_frame.setFrameStyle(QFrame.Box)
        logs_frame.setLineWidth(2)
        logs_layout = QVBoxLayout(logs_frame)

        self.log_text = QTextEdit()
        self.log_text.setFont(QFont("JetBrains Mono", 9))
        logs_layout.addWidget(QLabel("📜 Logs de Actividad en Tiempo Real:"))
        logs_layout.addWidget(self.log_text)

        layout.addWidget(logs_frame)



        return tab

    def create_anomalies_tab(self):
        """Crear pestaña de anomalías"""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        # Estadísticas rápidas
        stats_layout = QHBoxLayout()

        self.total_anomalies_label = QLabel("🚨 Anomalías Totales: 0")
        self.total_anomalies_label.setStyleSheet("font-size: 14px; font-weight: bold; color: #ff9800;")
        stats_layout.addWidget(self.total_anomalies_label)

        self.cycle_label = QLabel("🔄 Ciclos Completados: 0")
        self.cycle_label.setStyleSheet("font-size: 14px; font-weight: bold; color: #2196F3;")
        stats_layout.addWidget(self.cycle_label)

        stats_layout.addStretch()
        layout.addLayout(stats_layout)

        # Panel de controles para cargar datos históricos
        controls_frame = QFrame()
        controls_frame.setFrameStyle(QFrame.Box)
        controls_frame.setMaximumHeight(200)
        controls_layout = QVBoxLayout(controls_frame)

        # Título del panel de controles
        controls_layout.addWidget(QLabel("🔍 Cargar Datos Históricos de MongoDB:"))

        # Primera fila de controles
        row1_layout = QHBoxLayout()

        # Límite de resultados
        row1_layout.addWidget(QLabel("📊 Límite:"))
        self.limit_combo = QComboBox()
        self.limit_combo.addItems(["50", "100", "200", "500", "1000"])
        self.limit_combo.setCurrentText("100")
        self.limit_combo.setStyleSheet("""
            QComboBox {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 80px;
            }
        """)
        row1_layout.addWidget(self.limit_combo)

        # Severidad
        row1_layout.addWidget(QLabel("🚨 Severidad:"))
        self.severity_combo = QComboBox()
        self.severity_combo.addItem("Todas", "")
        self.severity_combo.setStyleSheet("""
            QComboBox {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 100px;
            }
        """)
        row1_layout.addWidget(self.severity_combo)

        # Prioridad
        row1_layout.addWidget(QLabel("🎯 Prioridad:"))
        self.priority_combo = QComboBox()
        self.priority_combo.addItem("Todas", "")
        self.priority_combo.setStyleSheet("""
            QComboBox {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 100px;
            }
        """)
        row1_layout.addWidget(self.priority_combo)

        row1_layout.addStretch()
        controls_layout.addLayout(row1_layout)

        # Segunda fila de controles
        row2_layout = QHBoxLayout()

        # Servicio
        row2_layout.addWidget(QLabel("🔧 Servicio:"))
        self.service_combo = QComboBox()
        self.service_combo.addItem("Todos", "")
        self.service_combo.setStyleSheet("""
            QComboBox {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 120px;
            }
        """)
        row2_layout.addWidget(self.service_combo)

        # Tipo de evento
        row2_layout.addWidget(QLabel("📋 Tipo:"))
        self.event_type_combo = QComboBox()
        self.event_type_combo.addItem("Todos", "")
        self.event_type_combo.setStyleSheet("""
            QComboBox {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 120px;
            }
        """)
        row2_layout.addWidget(self.event_type_combo)

        # Campo de búsqueda de texto
        row2_layout.addWidget(QLabel("🔍 Buscar:"))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Buscar en descripciones...")
        self.search_input.setStyleSheet("""
            QLineEdit {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 200px;
            }
        """)
        row2_layout.addWidget(self.search_input)

        row2_layout.addStretch()
        controls_layout.addLayout(row2_layout)

        # Tercera fila - controles de fecha y botones
        row3_layout = QHBoxLayout()

        # Fecha desde
        row3_layout.addWidget(QLabel("📅 Desde:"))
        self.date_from_input = QDateEdit()
        self.date_from_input.setDate(QDate.currentDate().addDays(-7))  # Últimos 7 días por defecto
        self.date_from_input.setCalendarPopup(True)
        self.date_from_input.setStyleSheet("""
            QDateEdit {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 120px;
            }
        """)
        row3_layout.addWidget(self.date_from_input)

        # Fecha hasta
        row3_layout.addWidget(QLabel("📅 Hasta:"))
        self.date_to_input = QDateEdit()
        self.date_to_input.setDate(QDate.currentDate())
        self.date_to_input.setCalendarPopup(True)
        self.date_to_input.setStyleSheet("""
            QDateEdit {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 120px;
            }
        """)
        row3_layout.addWidget(self.date_to_input)

        # Ordenamiento
        row3_layout.addWidget(QLabel("🔄 Ordenar por:"))
        self.sort_combo = QComboBox()
        self.sort_combo.addItems(["Fecha (más reciente)", "Fecha (más antigua)", "Severidad", "Prioridad"])
        self.sort_combo.setCurrentText("Fecha (más reciente)")
        self.sort_combo.setStyleSheet("""
            QComboBox {
                background-color: #2e2e2e;
                color: #ffffff;
                border: 1px solid #555;
                border-radius: 4px;
                padding: 5px;
                min-width: 150px;
            }
        """)
        row3_layout.addWidget(self.sort_combo)

        row3_layout.addStretch()

        # Botones de acción
        self.load_historical_btn = QPushButton("📥 Cargar Datos")
        self.load_historical_btn.clicked.connect(self.load_historical_anomalies)
        self.load_historical_btn.setStyleSheet("""
            QPushButton {
                background-color: #2196F3;
                color: white;
                border: none;
                padding: 8px 16px;
                font-size: 12px;
                border-radius: 5px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #0b7dda;
            }
        """)
        row3_layout.addWidget(self.load_historical_btn)

        self.clear_anomalies_btn = QPushButton("🗑️ Limpiar")
        self.clear_anomalies_btn.clicked.connect(self.clear_anomalies)
        self.clear_anomalies_btn.setStyleSheet("""
            QPushButton {
                background-color: #f44336;
                color: white;
                border: none;
                padding: 8px 16px;
                font-size: 12px;
                border-radius: 5px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #da190b;
            }
        """)
        row3_layout.addWidget(self.clear_anomalies_btn)

        controls_layout.addLayout(row3_layout)

        layout.addWidget(controls_frame)

        # Lista de anomalías
        self.anomalies_list = QListWidget()
        self.anomalies_list.setFont(QFont("JetBrains Mono", 10))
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
        anomalies_label = QLabel("🚨 Anomalías Detectadas:")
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
        layout.addWidget(anomalies_label)
        layout.addWidget(self.anomalies_list)

        # Detalle de anomalía seleccionada
        self.anomaly_detail = QTextEdit()
        self.anomaly_detail.setFont(QFont("JetBrains Mono", 9))
        self.anomaly_detail.setPlaceholderText("👆 Selecciona una anomalía para ver detalles completos...")
        self.anomaly_detail.setStyleSheet("""
            QTextEdit {
                border: 2px solid #555;
                border-radius: 8px;
                background-color: #1e1e1e;
                color: #ffffff;
            }
        """)
        layout.addWidget(QLabel("📋 Detalle de Anomalía:"))
        layout.addWidget(self.anomaly_detail)

        # Conectar señal de selección
        self.anomalies_list.itemClicked.connect(self.show_anomaly_detail)

        return tab

    def create_config_tab(self):
        """Crear pestaña de configuración"""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.config_text = QTextEdit()
        self.config_text.setFont(QFont("JetBrains Mono", 10))

        # Cargar configuración actual
        try:
            with open('config.yml', 'r') as f:
                config_content = f.read()
            self.config_text.setText(config_content)
        except:
            self.config_text.setText("❌ Error al cargar configuración")

        self.config_text.setStyleSheet("""
            QTextEdit {
                border: 2px solid #555;
                border-radius: 8px;
                background-color: #1e1e1e;
                color: #ffffff;
            }
        """)

        layout.addWidget(QLabel("⚙️ Archivo de Configuración (config.yml):"))
        layout.addWidget(self.config_text)

        # Botones de configuración
        config_buttons_layout = QHBoxLayout()

        save_config_btn = QPushButton("💾 Guardar Configuración")
        save_config_btn.clicked.connect(self.save_config)
        save_config_btn.setStyleSheet("""
            QPushButton {
                background-color: #2196F3;
                color: white;
                border: none;
                padding: 10px 20px;
                font-size: 12px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #0b7dda;
            }
        """)
        config_buttons_layout.addWidget(save_config_btn)

        reload_config_btn = QPushButton("🔄 Recargar")
        reload_config_btn.clicked.connect(self.reload_config)
        reload_config_btn.setStyleSheet("""
            QPushButton {
                background-color: #FF9800;
                color: white;
                border: none;
                padding: 10px 20px;
                font-size: 12px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #e68900;
            }
        """)
        config_buttons_layout.addWidget(reload_config_btn)

        test_mongodb_btn = QPushButton("🧪 Probar MongoDB")
        test_mongodb_btn.clicked.connect(self.test_mongodb_connection)
        test_mongodb_btn.setStyleSheet("""
            QPushButton {
                background-color: #9C27B0;
                color: white;
                border: none;
                padding: 10px 20px;
                font-size: 12px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #7B1FA2;
            }
        """)
        config_buttons_layout.addWidget(test_mongodb_btn)

        config_buttons_layout.addStretch()
        layout.addLayout(config_buttons_layout)

        return tab

    def create_stats_tab(self):
        """Crear pestaña de estadísticas"""
        tab = QWidget()
        layout = QVBoxLayout(tab)

        self.stats_text = QTextEdit()
        self.stats_text.setFont(QFont("JetBrains Mono", 10))
        self.stats_text.setStyleSheet("""
            QTextEdit {
                border: 2px solid #555;
                border-radius: 8px;
                background-color: #1e1e1e;
                color: #ffffff;
            }
        """)

        layout.addWidget(QLabel("📈 Estadísticas del Sistema:"))
        layout.addWidget(self.stats_text)

        # Botón actualizar estadísticas
        update_stats_btn = QPushButton("🔄 Actualizar Estadísticas")
        update_stats_btn.clicked.connect(self.update_statistics)
        update_stats_btn.setStyleSheet("""
            QPushButton {
                background-color: #9C27B0;
                color: white;
                border: none;
                padding: 10px 20px;
                font-size: 12px;
                border-radius: 5px;
                margin-top: 10px;
            }
            QPushButton:hover {
                background-color: #7B1FA2;
            }
        """)
        layout.addWidget(update_stats_btn)

        return tab

    def setup_dark_theme(self):
        """Configurar tema oscuro moderno"""
        self.setStyleSheet("""
            QMainWindow {
                background-color: #121212;
                color: #ffffff;
            }
            QWidget {
                background-color: #121212;
                color: #ffffff;
            }
            QTextEdit {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 2px solid #333;
                border-radius: 8px;
            }
            QListWidget {
                background-color: #1e1e1e;
                color: #ffffff;
                border: 2px solid #333;
                border-radius: 8px;
            }

            QTabWidget::pane {
                border: 2px solid #333;
                background-color: #121212;
                border-radius: 8px;
            }
            QTabBar::tab {
                background-color: #1e1e1e;
                color: #ffffff;
                padding: 12px 20px;
                margin-right: 2px;
                border: 2px solid #333;
                border-bottom: none;
                border-radius: 8px 8px 0 0;
            }
            QTabBar::tab:selected {
                background-color: #4CAF50;
                color: #ffffff;
                font-weight: bold;
            }
            QTabBar::tab:hover {
                background-color: #2e2e2e;
            }
            QFrame {
                border: 2px solid #333;
                border-radius: 8px;
            }
            QStatusBar {
                background-color: #1e1e1e;
                color: #ffffff;
                border-top: 2px solid #333;
            }
        """)

    def start_analysis(self):
        """Iniciar análisis de logs"""
        if self.analyzer_thread and self.analyzer_thread.isRunning():
            QMessageBox.warning(self, "⚠️ Análisis en Curso", "Ya hay un análisis en ejecución.")
            return

        # Crear nuevo hilo de análisis
        self.analyzer_thread = LogAnalyzerThread()

        # Inicializar conexión MongoDB
        self.analyzer_thread.mongodb = MongoDBHandler(MONGODB_CONFIG)
        if not self.analyzer_thread.mongodb.connect():
            QMessageBox.critical(self, "❌ Error de Conexión",
                "No se pudo conectar a MongoDB. Verifica la configuración.")
            return

        self.update_log(f"[+] Conectado a MongoDB: {MONGODB_CONFIG['host']}:{MONGODB_CONFIG['port']}")
        self.update_log(f"[+] Base de datos: {MONGODB_CONFIG['database']}")
        self.update_log(f"[+] Colección: {MONGODB_CONFIG['collection']}")

        # Conectar señales
        self.analyzer_thread.progress_update.connect(self.update_log)
        self.analyzer_thread.anomaly_found.connect(self.add_anomaly)
        self.analyzer_thread.scan_complete.connect(self.scan_finished)
        self.analyzer_thread.suspicious_lines_found.connect(self.update_suspicious_count)

        # Actualizar controles
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status_label.setText("Estado: 🔄 Analizando...")
        self.start_time = time.time()

        # Limpiar áreas
        self.log_text.clear()
        self.anomalies_list.clear()
        self.anomaly_detail.clear()

        # Resetear estadísticas
        self.cycle_count = 0
        self.total_anomalies = 0

        # Iniciar análisis
        self.analyzer_thread.start()

        # Mostrar información inicial
        cooldown_text = f"{COOLDOWN} segundos"
        batch_text = f"{BATCH_SIZE}"
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        self.info_text.setText(f"""
═══════════════════════════════════════════════════════════════
                    📋 CONFIGURACIÓN DEL SISTEMA
═══════════════════════════════════════════════════════════════
  🤖 Modelo de IA: {MODEL}
  ⏱️  Cooldown: {cooldown_text}
  📦 Batch Size: {batch_text}
  📁 Alertas: {ALERTS_DIR}
  🗄️  MongoDB: {MONGODB_CONFIG['host']}:{MONGODB_CONFIG['port']}
  📊 Base de Datos: {MONGODB_CONFIG['database']}
  📋 Colección: {MONGODB_CONFIG['collection']}
  🚀 Inicio: {timestamp}
═══════════════════════════════════════════════════════════════
        """.strip())

    def stop_analysis(self):
        """Detener análisis de logs"""
        if self.analyzer_thread:
            self.analyzer_thread.stop()

            # Cerrar conexión MongoDB
            if self.analyzer_thread.mongodb:
                self.analyzer_thread.mongodb.close()
                self.update_log("[+] Conexión MongoDB cerrada")

        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_label.setText("Estado: 🟢 Detenido")

    def update_log(self, message):
        """Actualizar área de logs"""
        # Agregar timestamp a cada mensaje
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted_message = f"[{timestamp}] {message}"

        self.log_text.append(formatted_message)

        # Auto-scroll al final
        cursor = self.log_text.textCursor()
        cursor.movePosition(QTextCursor.End)
        self.log_text.setTextCursor(cursor)

        # Limitar líneas para evitar sobrecarga de memoria
        if self.log_text.document().lineCount() > 1000:
            self.log_text.clear()

    def add_anomaly(self, anomaly):
        """Agregar anomalía a la lista con formato mejorado"""
        self.total_anomalies += 1

        # Extraer datos del nuevo formato mejorado
        description = anomaly.get('description', 'Sin descripción')
        severity = anomaly.get('severity', 'Desconocida')
        priority = anomaly.get('priority', 'MEDIA')
        service = anomaly.get('service', 'No especificado')
        event_type = anomaly.get('event_type', 'No especificado')

        # Crear texto descriptivo mejorado
        display_text = f"🔍 {description[:50]}...   📊 {severity}   🎯 {priority}"

        # Crear ítem con colores según severidad mejorada
        item = QListWidgetItem(display_text)
        item.setData(Qt.UserRole, anomaly)

        # Sistema de colores mejorado según severidad
        severity_colors = {
            'crítica': ("#8B0000", "#FFFFFF"),      # Rojo oscuro
            'alta': ("#d32f2f", "#ffffff"),         # Rojo
            'media': ("#f57c00", "#000000"),        # Naranja
            'baja': ("#1976d2", "#ffffff")          # Azul
        }

        color_bg, color_fg = severity_colors.get(severity.lower(), ("#666666", "#ffffff"))
        item.setBackground(QColor(color_bg))
        item.setForeground(QColor(color_fg))

        # Tooltip con información adicional
        tooltip_text = f"""
        Descripción: {description}
        Severidad: {severity}
        Prioridad: {priority}
        Servicio: {service}
        Tipo: {event_type}
        """
        item.setToolTip(tooltip_text)

        self.anomalies_list.insertItem(0, item)  # Agregar al principio
        self.update_anomalies_count()

    def show_anomaly_detail(self, item):
        """Mostrar detalle completo de anomalía seleccionada"""
        anomaly = item.data(Qt.UserRole)
        if anomaly:
            # Usar el formateador para generar el detalle formateado
            formatter = AlertFormatter(width=120)
            detail_text = formatter.format_alert(anomaly)
            self.anomaly_detail.setText(detail_text)

    def scan_finished(self, scan_time):
        """Manejador de escaneo completado"""
        self.cycle_count += 1
        self.update_log(f"[+] Escaneo completado en {scan_time:.2f} segundos")
        self.update_cycles_count()

    def update_suspicious_count(self, count):
        """Actualizar contador de líneas sospechosas"""
        self.update_log(f"[!] Encontradas {count} líneas sospechosas")

    def update_info(self):
        """Actualizar información periódicamente"""
        # Función simplificada sin barra de progreso
        pass

    def update_anomalies_count(self):
        """Actualizar contador de anomalías"""
        self.total_anomalies_label.setText(f"🚨 Anomalías Totales: {self.total_anomalies}")

    def update_cycles_count(self):
        """Actualizar contador de ciclos"""
        self.cycle_label.setText(f"🔄 Ciclos Completados: {self.cycle_count}")

    def save_config(self):
        """Guardar configuración"""
        try:
            config_content = self.config_text.toPlainText()
            with open('config.yml', 'w') as f:
                f.write(config_content)
            QMessageBox.information(self, "✅ Guardado", "Configuración guardada correctamente.")
        except Exception as e:
            QMessageBox.critical(self, "❌ Error", f"Error al guardar configuración: {e}")

    def reload_config(self):
        """Recargar configuración"""
        try:
            with open('config.yml', 'r') as f:
                config_content = f.read()
            self.config_text.setText(config_content)
            QMessageBox.information(self, "✅ Recargado", "Configuración recargada correctamente.")
        except Exception as e:
            QMessageBox.critical(self, "❌ Error", f"Error al recargar configuración: {e}")

    def update_statistics(self):
        """Actualizar estadísticas"""
        uptime = "N/A"
        if self.start_time:
            uptime_seconds = int(time.time() - self.start_time)
            hours, remainder = divmod(uptime_seconds, 3600)
            minutes, seconds = divmod(remainder, 60)
            uptime = f"{hours:02d}:{minutes:02d}:{seconds:02d}"

        # Crear estadísticas formateadas correctamente
        cycles_text = f"{self.cycle_count}"
        anomalies_text = f"{self.total_anomalies}"
        alerts_count = len([f for f in os.listdir(ALERTS_DIR) if f.startswith('alert_')])
        alerts_text = f"{alerts_count}"
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        stats = f"""
══════════════════════════════════════════════════════════════════
                    📈 ESTADÍSTICAS DEL SISTEMA
══════════════════════════════════════════════════════════════════
  🔄 Ciclos Completados: {cycles_text}
  🚨 Anomalías Detectadas: {anomalies_text}
  ⏱️  Tiempo de Funcionamiento: {uptime}
  🤖 Modelo de IA: {MODEL}
  📦 Tamaño de Lote: {BATCH_SIZE}
  ⏳ Cooldown: {COOLDOWN} segundos
  📁 Alertas Generadas: {alerts_text}
  🕐 Última Actualización: {timestamp}
══════════════════════════════════════════════════════════════════
        """.strip()

        self.stats_text.setText(stats)

    def show_about(self):
        """Mostrar información acerca de"""
        QMessageBox.about(self, "ℹ️ Acerca de SOC OLLAMA Log Analyzer",
            """
            <h3>🔍 SOC OLLAMA Log Analyzer</h3>
            <p><b>Versión:</b> 1.0</p>
            <p><b>Descripción:</b> Analizador avanzado de logs del sistema con inteligencia artificial</p>
            <p><b>Tecnologías:</b> PySide6, Ollama, Python</p>
            <p><b>Características:</b></p>
            <ul>
                <li>🚀 Análisis en tiempo real de múltiples logs del sistema</li>
                <li>🤖 Detección de anomalías usando modelos de IA</li>
                <li>🎨 Interfaz gráfica moderna y responsiva</li>
                <li>📊 Estadísticas y métricas detalladas</li>
                <li>💾 Gestión avanzada de alertas</li>
            </ul>
            <p><b>Desarrollado con ❤️ para ciberseguridad</b></p>
            """)

    def load_historical_anomalies(self):
        """Cargar anomalías históricas desde MongoDB con filtros aplicados"""
        try:
            # Crear conexión temporal a MongoDB para cargar datos históricos
            mongodb = MongoDBHandler(MONGODB_CONFIG)
            if not mongodb.connect():
                QMessageBox.critical(self, "❌ Error de Conexión",
                    "No se pudo conectar a MongoDB. Verifica la configuración.")
                return

            # Construir filtros
            filters = {}

            # Obtener valores de los controles
            if self.severity_combo.currentData() and self.severity_combo.currentData() != "":
                filters['severity'] = self.severity_combo.currentData()

            if self.priority_combo.currentData() and self.priority_combo.currentData() != "":
                filters['priority'] = self.priority_combo.currentData()

            if self.service_combo.currentData() and self.service_combo.currentData() != "":
                filters['service'] = self.service_combo.currentData()

            if self.event_type_combo.currentData() and self.event_type_combo.currentData() != "":
                filters['event_type'] = self.event_type_combo.currentData()

            # Filtros de fecha
            date_from_qt = self.date_from_input.date()
            date_to_qt = self.date_to_input.date()

            # Convertir QDate a datetime.date de Python
            from datetime import date
            date_from = date(date_from_qt.year(), date_from_qt.month(), date_from_qt.day())
            date_to = date(date_to_qt.year(), date_to_qt.month(), date_to_qt.day())

            # Convertir fechas a datetime para comparación
            from datetime import datetime as dt
            date_from_dt = dt.combine(date_from, dt.min.time())
            date_to_dt = dt.combine(date_to, dt.max.time())

            filters['date_from'] = date_from_dt
            filters['date_to'] = date_to_dt

            # Filtro de texto
            search_text = self.search_input.text().strip()
            if search_text:
                filters['description'] = search_text

            # Obtener límite
            limit = int(self.limit_combo.currentText())

            # Determinar ordenamiento
            sort_option = self.sort_combo.currentText()
            sort_by = "timestamp"
            sort_order = -1  # Más reciente primero por defecto

            if "más antigua" in sort_option:
                sort_order = 1
            elif "severidad" in sort_option:
                sort_by = "severity"
            elif "prioridad" in sort_option:
                sort_by = "priority"

            # Cargar anomalías
            self.update_log(f"[+] Cargando anomalías históricas con filtros aplicados...")
            anomalies = mongodb.load_anomalies(limit=limit, filters=filters, sort_by=sort_by, sort_order=sort_order)

            # Limpiar lista actual
            self.anomalies_list.clear()

            # Agregar anomalías cargadas
            loaded_count = 0
            for anomaly in anomalies:
                self.add_historical_anomaly(anomaly)
                loaded_count += 1

            # Actualizar estadísticas
            self.total_anomalies = loaded_count
            self.update_anomalies_count()

            # Mostrar resultado
            if loaded_count > 0:
                self.update_log(f"[✅] Cargadas {loaded_count} anomalías históricas desde MongoDB")
                QMessageBox.information(self, "✅ Carga Completa",
                    f"Se cargaron {loaded_count} anomalías históricas desde MongoDB.")
            else:
                self.update_log(f"[⚠️] No se encontraron anomalías con los filtros aplicados")
                QMessageBox.information(self, "⚠️ Sin Resultados",
                    "No se encontraron anomalías con los filtros aplicados.")

            # Cerrar conexión
            mongodb.close()

        except Exception as e:
            self.update_log(f"[❌] Error cargando anomalías históricas: {e}")
            QMessageBox.critical(self, "❌ Error", f"Error al cargar datos históricos: {e}")

    def add_historical_anomaly(self, anomaly):
        """Agregar anomalía histórica a la lista (similar a add_anomaly pero para datos cargados)"""
        # Extraer datos del formato de anomalía
        description = anomaly.get('description', 'Sin descripción')
        severity = anomaly.get('severity', 'Desconocida')
        priority = anomaly.get('priority', 'MEDIA')
        service = anomaly.get('service', 'No especificado')
        event_type = anomaly.get('event_type', 'No especificado')

        # Crear texto descriptivo mejorado
        display_text = f"🔍 {description[:50]}...   📊 {severity}   🎯 {priority}"

        # Crear ítem con colores según severidad mejorada
        item = QListWidgetItem(display_text)
        item.setData(Qt.UserRole, anomaly)

        # Sistema de colores mejorado según severidad
        severity_colors = {
            'crítica': ("#8B0000", "#FFFFFF"),      # Rojo oscuro
            'alta': ("#d32f2f", "#ffffff"),         # Rojo
            'media': ("#f57c00", "#000000"),        # Naranja
            'baja': ("#1976d2", "#ffffff")          # Azul
        }

        color_bg, color_fg = severity_colors.get(severity.lower(), ("#666666", "#ffffff"))
        item.setBackground(QColor(color_bg))
        item.setForeground(QColor(color_fg))

        # Tooltip con información adicional incluyendo timestamp
        timestamp = anomaly.get('timestamp', 'N/A')
        if isinstance(timestamp, str) and timestamp:
            try:
                # Intentar formatear timestamp si es posible
                if 'T' in timestamp:
                    dt_obj = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    formatted_timestamp = dt_obj.strftime('%Y-%m-%d %H:%M:%S')
                else:
                    formatted_timestamp = timestamp
            except:
                formatted_timestamp = str(timestamp)
        else:
            formatted_timestamp = "N/A"

        tooltip_text = f"""
        Descripción: {description}
        Severidad: {severity}
        Prioridad: {priority}
        Servicio: {service}
        Tipo: {event_type}
        Fecha: {formatted_timestamp}
        """
        item.setToolTip(tooltip_text)

        self.anomalies_list.addItem(item)  # Agregar al final para datos históricos

    def clear_anomalies(self):
        """Limpiar lista de anomalías"""
        self.anomalies_list.clear()
        self.anomaly_detail.clear()
        self.total_anomalies = 0
        self.update_anomalies_count()
        self.update_log("[+] Lista de anomalías limpiada")

    def populate_filter_combos(self):
        """Poblar los combos de filtro con valores únicos de MongoDB"""
        try:
            # Crear conexión temporal para obtener valores únicos
            mongodb = MongoDBHandler(MONGODB_CONFIG)
            if not mongodb.connect():
                self.update_log("[⚠️] No se pudo conectar a MongoDB para poblar filtros")
                return

            # Obtener valores únicos para cada campo
            severities = mongodb.get_distinct_values('severity')
            priorities = mongodb.get_distinct_values('priority')
            services = mongodb.get_distinct_values('service')
            event_types = mongodb.get_distinct_values('event_type')

            # Poblar combos (manteniendo el ítem "Todas" al principio)
            self.severity_combo.clear()
            self.severity_combo.addItem("Todas", "")
            for severity in severities:
                if severity and severity != 'unknown':
                    self.severity_combo.addItem(severity.capitalize(), severity)

            self.priority_combo.clear()
            self.priority_combo.addItem("Todas", "")
            for priority in priorities:
                if priority and priority != 'MEDIA':
                    self.priority_combo.addItem(priority.capitalize(), priority)

            self.service_combo.clear()
            self.service_combo.addItem("Todos", "")
            for service in services:
                if service and service != 'unknown':
                    self.service_combo.addItem(service.capitalize(), service)

            self.event_type_combo.clear()
            self.event_type_combo.addItem("Todos", "")
            for event_type in event_types:
                if event_type and event_type != 'unknown':
                    self.event_type_combo.addItem(event_type.capitalize(), event_type)

            mongodb.close()
            self.update_log(f"[+] Filtros poblados: {len(severities)} severidades, {len(priorities)} prioridades, {len(services)} servicios, {len(event_types)} tipos")

        except Exception as e:
            self.update_log(f"[⚠️] Error poblando filtros: {e}")

    def initialize_historical_data(self):
        """Inicializar datos históricos cuando se muestra la pestaña por primera vez"""
        # Poblar filtros con valores únicos de MongoDB
        self.populate_filter_combos()

        # Cargar datos históricos iniciales (últimas 100 anomalías)
        QTimer.singleShot(1000, self.load_initial_historical_data)  # Pequeño delay para asegurar que la interfaz esté lista

    def load_initial_historical_data(self):
        """Cargar datos históricos iniciales"""
        try:
            # Configurar filtros por defecto (últimos 7 días)
            self.date_from_input.setDate(QDate.currentDate().addDays(-7))
            self.date_to_input.setDate(QDate.currentDate())
            self.limit_combo.setCurrentText("100")

            # Cargar datos iniciales
            self.load_historical_anomalies()

        except Exception as e:
            self.update_log(f"[⚠️] Error cargando datos históricos iniciales: {e}")

    def on_tab_changed(self, index):
        """Manejador de cambio de pestaña"""
        try:
            # Si se seleccionó la pestaña de anomalías (índice 1) y aún no se han inicializado los datos históricos
            if index == 1 and not hasattr(self, '_historical_initialized'):
                self._historical_initialized = True
                self.initialize_historical_data()
        except Exception as e:
            self.update_log(f"[⚠️] Error en cambio de pestaña: {e}")

    def test_mongodb_connection(self):
        """Probar conexión a MongoDB y mostrar estadísticas básicas"""
        try:
            mongodb = MongoDBHandler(MONGODB_CONFIG)
            if mongodb.connect():
                # Obtener estadísticas básicas
                stats = mongodb.get_anomalies_stats()

                if stats and stats.get('total_anomalies', 0) > 0:
                    self.update_log(f"[✅] Conexión MongoDB exitosa - {stats['total_anomalies']} anomalías almacenadas")

                    # Mostrar estadísticas básicas en el área de logs
                    severity_stats = stats.get('severity_stats', [])
                    if severity_stats:
                        self.update_log("[📊] Estadísticas por severidad:")
                        for stat in severity_stats[:5]:  # Top 5
                            self.update_log(f"     • {stat['_id']}: {stat['count']}")

                    # Mostrar rango de fechas si está disponible
                    date_range = stats.get('date_range', {})
                    if date_range:
                        first_date = date_range.get('first_date', 'N/A')
                        last_date = date_range.get('last_date', 'N/A')
                        self.update_log(f"[📅] Rango de fechas: {first_date} - {last_date}")

                else:
                    self.update_log("[ℹ️] Conexión MongoDB exitosa - No hay anomalías almacenadas aún")

                mongodb.close()
                return True
            else:
                self.update_log("[❌] Error de conexión a MongoDB")
                return False

        except Exception as e:
            self.update_log(f"[❌] Error probando conexión MongoDB: {e}")
            return False

def main():
    """Función principal"""
    app = QApplication(sys.argv)

    # Configurar aplicación
    app.setApplicationName("SOC OLLAMA Log Analyzer")
    app.setApplicationVersion("1.0")
    app.setOrganizationName("SOC OLLAMA")

    # Configurar ícono de aplicación (si existe)
    # app.setWindowIcon(QIcon("icon.png"))

    # Crear ventana principal
    window = MainWindow()
    window.show()

    # Ejecutar aplicación
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
