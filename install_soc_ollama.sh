#!/bin/bash

# ============================================================================
# SOC OLLAMA - Script de Instalación Automatizada
# ============================================================================
# Este script instala automáticamente todas las dependencias necesarias
# para el proyecto SOC OLLAMA incluyendo Python, Ollama, MongoDB y más.
#
# Uso: sudo bash install_soc_ollama.sh
#
# Autor: Nito
# ============================================================================

set -e  # Salir inmediatamente si ocurre un error

# Colores para output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Función para logging
log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Verificar si se ejecuta como root
if [[ $EUID -eq 0 ]]; then
   log_error "Este script no debe ejecutarse como root. Ejecute como usuario normal."
   exit 1
fi

# ============================================================================
# VERIFICACIÓN DE PRERREQUISITOS
# ============================================================================

log_info "Verificando prerrequisitos..."

# Verificar si conda está instalado
if ! command -v conda &> /dev/null; then
    log_error "Conda no está instalado. Por favor instale Miniconda o Anaconda primero."
    log_info "Visite: https://docs.conda.io/en/latest/miniconda.html"
    exit 1
fi

log_success "Conda encontrado: $(conda --version)"

# Verificar si git está instalado
if ! command -v git &> /dev/null; then
    log_error "Git no está instalado. Instalando..."
    sudo apt-get update && sudo apt-get install -y git
fi

log_success "Git encontrado: $(git --version)"

# ============================================================================
# CREACIÓN DEL ENTORNO CONDA
# ============================================================================

ENV_NAME="soc_ollama"
PYTHON_VERSION="3.9"

log_info "Creando entorno Conda: $ENV_NAME con Python $PYTHON_VERSION..."

# Crear entorno conda
conda create -n $ENV_NAME python=$PYTHON_VERSION -y

# Activar entorno
log_info "Activando entorno $ENV_NAME..."
source "$(conda info --base)/etc/profile.d/conda.sh"
conda activate $ENV_NAME

log_success "Entorno Conda creado y activado"

# ============================================================================
# INSTALACIÓN DE DEPENDENCIAS PYTHON
# ============================================================================

log_info "Instalando dependencias Python..."

# Instalar dependencias principales
pip install -r requirements.txt

# Instalar herramientas de desarrollo adicionales
pip install pytest pytest-cov black flake8

log_success "Dependencias Python instaladas"

# ============================================================================
# INSTALACIÓN Y CONFIGURACIÓN DE OLLAMA
# ============================================================================

log_info "Instalando y configurando Ollama..."

# Verificar si Ollama ya está instalado
if ! command -v ollama &> /dev/null; then
    # Instalar Ollama
    curl -fsSL https://ollama.ai/install.sh | sh

    # Iniciar servicio Ollama
    log_info "Iniciando servicio Ollama..."
    nohup ollama serve > /tmp/ollama.log 2>&1 &
    sleep 5
else
    log_info "Ollama ya está instalado"
fi

# Verificar si el servicio está corriendo
if pgrep -x "ollama" > /dev/null; then
    log_success "Servicio Ollama iniciado correctamente"
else
    log_error "No se pudo iniciar Ollama. Verifique la instalación."
    exit 1
fi

# Descargar modelo requerido
log_info "Descargando modelo Mistral..."
ollama pull mistral:latest

log_success "Ollama configurado con modelo Mistral"

# ============================================================================
# INSTALACIÓN Y CONFIGURACIÓN DE MONGODB
# ============================================================================

log_info "Instalando y configurando MongoDB..."

# Verificar si MongoDB ya está instalado
if ! command -v mongod &> /dev/null; then
    # Instalar MongoDB (Ubuntu/Debian)
    if command -v apt-get &> /dev/null; then
        # Agregar clave GPG de MongoDB
        wget -qO - https://www.mongodb.org/static/pgp/server-6.0.asc | sudo apt-key add -

        # Agregar repositorio de MongoDB
        echo "deb [ arch=amd64,arm64 ] https://repo.mongodb.org/apt/ubuntu jammy/mongodb-org/6.0 multiverse" | sudo tee /etc/apt/sources.list.d/mongodb-org-6.0.list

        # Actualizar e instalar
        sudo apt-get update
        sudo apt-get install -y mongodb-org

        # Iniciar MongoDB
        sudo systemctl start mongod
        sudo systemctl enable mongod

    elif command -v yum &> /dev/null; then
        # Para sistemas RHEL/CentOS
        sudo tee /etc/yum.repos.d/mongodb-org-6.0.repo > /dev/null <<EOF
[mongodb-org-6.0]
name=MongoDB Repository
baseurl=https://repo.mongodb.org/yum/redhat/\$releasever/mongodb-org/6.0/x86_64/
gpgcheck=1
enabled=1
gpgkey=https://www.mongodb.org/static/pgp/server-6.0.asc
EOF

        sudo yum install -y mongodb-org
        sudo systemctl start mongod
        sudo systemctl enable mongod
    else
        log_error "Sistema operativo no soportado. Instale MongoDB manualmente."
        exit 1
    fi
else
    log_info "MongoDB ya está instalado"
fi

# Verificar si MongoDB está corriendo
if pgrep -x "mongod" > /dev/null; then
    log_success "Servicio MongoDB iniciado correctamente"
else
    log_error "No se pudo iniciar MongoDB. Verifique la instalación."
    exit 1
fi

# ============================================================================
# CONFIGURACIÓN DEL PROYECTO
# ============================================================================

log_info "Configurando proyecto..."

# Crear directorio de alertas si no existe
mkdir -p alerts

# Verificar permisos de escritura en /var/log
if [ -w /var/log ]; then
    log_success "Permisos de escritura en /var/log verificados"
else
    log_warning "No tiene permisos de escritura en /var/log"
    log_info "Algunos logs pueden no estar disponibles para el análisis"
fi

# ============================================================================
# VERIFICACIÓN DE INSTALACIÓN
# ============================================================================

log_info "Verificando instalación..."

# Probar importaciones de Python
python -c "
import requests
import yaml
import pymongo
try:
    from PySide6.QtWidgets import QApplication
    print('PySide6 disponible')
except ImportError:
    print('PySide6 no disponible (interfaz gráfica no funcional)')
print('Todas las dependencias principales están disponibles')
"

# Probar conexión con servicios
python -c "
import requests
import pymongo
import time

# Probar Ollama
try:
    response = requests.get('http://localhost:11434/api/tags', timeout=5)
    if response.status_code == 200:
        print('✅ Ollama API accesible')
    else:
        print('❌ Ollama API no responde correctamente')
except:
    print('❌ No se puede conectar con Ollama API')

# Probar MongoDB
try:
    client = pymongo.MongoClient('mongodb://localhost:27017/', serverSelectionTimeoutMS=5000)
    client.admin.command('ping')
    print('✅ MongoDB conectado correctamente')
except Exception as e:
    print(f'❌ Error conectando con MongoDB: {e}')
"

# ============================================================================
# INFORMACIÓN FINAL
# ============================================================================

log_success "¡Instalación completada exitosamente!"
echo
echo "================================================================="
echo "              SOC OLLAMA - Instalación Completa"
echo "================================================================="
echo
echo "📋 Servicios instalados:"
echo "   • Python $PYTHON_VERSION (en entorno conda: $ENV_NAME)"
echo "   • Ollama con modelo Mistral"
echo "   • MongoDB 6.0"
echo "   • Todas las dependencias Python"
echo
echo "🚀 Para usar el sistema:"
echo "   1. Activar el entorno: conda activate $ENV_NAME"
echo "   2. Ejecutar interfaz gráfica: python gui_log_analyzer.py"
echo "   3. O ejecutar CLI: python realtime_log_analyzer.py"
echo
echo "⚙️ Configuración:"
echo "   • Archivo de configuración: config.yml"
echo "   • Logs de alertas: ./alerts/"
echo "   • Base de datos MongoDB: soc_logs -> log_anomalies"
echo
echo "🛠️ Comandos útiles:"
echo "   • Ver logs del sistema: python log_file_scanner.py"
echo "   • Probar formateador: python test_alert_formatter.py"
echo "   • Ver estadísticas: consultar la interfaz gráfica"
echo
echo "================================================================="
log_info "¡El sistema SOC OLLAMA está listo para usar!"
