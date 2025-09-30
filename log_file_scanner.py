#!/usr/bin/env python3
"""
Escáner de Archivos de Log - SOC OLLAMA
Utilidad para buscar y listar archivos de log en el sistema incluyendo subdirectorios

Author: Nito
"""

import os
import yaml

# Cargar configuración
with open('config.yml') as f:
    config = yaml.safe_load(f)

# Función para obtener archivos de log (igual que en el código)
def get_log_files():
    log_dirs = ['/var/log']  # Directorios base donde buscar logs
    log_files = []

    try:
        # Buscar en múltiples directorios de logs comunes
        search_dirs = ['/var/log']

        # Agregar otros directorios comunes de logs si existen
        common_log_dirs = ['/var/log/apt', '/var/log/cups', '/var/log/mysql', '/var/log/apache2', '/var/log/nginx']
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
        print(f'Error al buscar archivos de log: {e}')
        log_files = ['/var/log/auth.log', '/var/log/syslog']

    return sorted(log_files)

# Mostrar resultados
log_files = get_log_files()
print(f'📋 EL PROYECTO AHORA BUSCA EN SUBCARPETAS:')
print(f'🔍 ENCONTRADOS: {len(log_files)} archivos de log incluyendo subcarpetas')
print('=' * 80)

# Mostrar logs organizados por directorio
logs_by_dir = {}
for log_path in log_files:
    directory = os.path.dirname(log_path)
    if directory not in logs_by_dir:
        logs_by_dir[directory] = []
    logs_by_dir[directory].append(log_path)

for directory in sorted(logs_by_dir.keys()):
    print(f'\n📁 {directory}:')
    for log_path in sorted(logs_by_dir[directory]):
        filename = os.path.basename(log_path)
        print(f'   📄 {filename}')

print(f'\n{"=" * 80}')
print(f'📊 TOTAL: {len(log_files)} archivos de log bajo supervisión completa')
print(f'📂 Directorios analizados: {len(logs_by_dir)}')
