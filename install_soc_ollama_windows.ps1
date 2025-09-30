# ============================================================================
# SOC OLLAMA - Script de Instalación para Windows
# ============================================================================
# Este script instala automáticamente todas las dependencias necesarias
# para el proyecto SOC OLLAMA en sistemas Windows.
#
# Uso: Ejecutar como Administrador en PowerShell
#      Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
#      .\install_soc_ollama_windows.ps1
#
# Autor: Nito
# ============================================================================

param(
    [switch]$SkipMongoDB,
    [switch]$SkipOllama,
    [switch]$OnlyDependencies,
    [string]$CondaEnv = "soc_ollama"
)

# Colores para output
$Green = "Green"
$Red = "Red"
$Yellow = "Yellow"
$Blue = "Blue"
$White = "White"

# Función para logging
function Write-ColorOutput {
    param(
        [string]$Message,
        [string]$Color = "White"
    )
    Write-Host $Message -ForegroundColor $Color
}

function Write-Success {
    param([string]$Message)
    Write-Host "[SUCCESS] $Message" -ForegroundColor $Green
}

function Write-Error {
    param([string]$Message)
    Write-Host "[ERROR] $Message" -ForegroundColor $Red
}

function Write-Warning {
    param([string]$Message)
    Write-Host "[WARNING] $Message" -ForegroundColor $Yellow
}

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor $Blue
}

# ============================================================================
# VERIFICACIÓN DE PERMISOS Y PRERREQUISITOS
# ============================================================================

Write-Info "Verificando permisos y prerrequisitos..."

# Verificar si se ejecuta como Administrador
$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Error "Este script debe ejecutarse como Administrador."
    Write-Info "Reinicie PowerShell como Administrador e intente nuevamente."
    exit 1
}

# Verificar si conda está instalado
try {
    $condaVersion = conda --version 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Success "Conda encontrado: $condaVersion"
    } else {
        throw "Conda no encontrado"
    }
} catch {
    Write-Error "Conda no está instalado. Por favor instale Miniconda o Anaconda primero."
    Write-Info "Visite: https://docs.conda.io/en/latest/miniconda.html"
    exit 1
}

# Verificar si git está instalado
try {
    $gitVersion = git --version 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Success "Git encontrado: $gitVersion"
    } else {
        throw "Git no encontrado"
    }
} catch {
    Write-Warning "Git no encontrado. Instalando Git para Windows..."
    # Descargar e instalar Git
    $gitInstallerUrl = "https://github.com/git-for-windows/git/releases/download/v2.43.0.windows.1/Git-2.43.0-64-bit.exe"
    $gitInstaller = "$env:TEMP\git-installer.exe"

    Invoke-WebRequest -Uri $gitInstallerUrl -OutFile $gitInstaller
    Start-Process -FilePath $gitInstaller -ArgumentList "/VERYSILENT", "/NORESTART" -Wait
    Remove-Item $gitInstaller -ErrorAction SilentlyContinue

    Write-Success "Git instalado correctamente"
}

# ============================================================================
# CREACIÓN DEL ENTORNO CONDA
# ============================================================================

$PythonVersion = "3.9"

Write-Info "Creando entorno Conda: $CondaEnv con Python $PythonVersion..."

# Crear entorno conda
conda create -n $CondaEnv python=$PythonVersion -y

# Activar entorno
Write-Info "Activando entorno $CondaEnv..."
conda activate $CondaEnv

Write-Success "Entorno Conda creado y activado"

# ============================================================================
# INSTALACIÓN DE DEPENDENCIAS PYTHON
# ============================================================================

Write-Info "Instalando dependencias Python..."

# Instalar dependencias principales
pip install -r requirements.txt

# Instalar herramientas de desarrollo adicionales
pip install pytest pytest-cov black flake8

Write-Success "Dependencias Python instaladas"

# ============================================================================
# INSTALACIÓN Y CONFIGURACIÓN DE OLLAMA (Windows)
# ============================================================================

if (-not $SkipOllama) {
    Write-Info "Instalando y configurando Ollama para Windows..."

    # Verificar si Ollama ya está instalado
    try {
        $ollamaVersion = ollama --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Info "Ollama ya está instalado: $ollamaVersion"
        } else {
            throw "Ollama no encontrado"
        }
    } catch {
        # Instalar Ollama para Windows
        $ollamaInstallerUrl = "https://ollama.ai/download/OllamaSetup.exe"
        $ollamaInstaller = "$env:TEMP\OllamaSetup.exe"

        Write-Info "Descargando instalador de Ollama..."
        Invoke-WebRequest -Uri $ollamaInstallerUrl -OutFile $ollamaInstaller

        Write-Info "Ejecutando instalador de Ollama..."
        Start-Process -FilePath $ollamaInstaller -ArgumentList "/quiet" -Wait
        Remove-Item $ollamaInstaller -ErrorAction SilentlyContinue

        Write-Success "Ollama instalado correctamente"
    }

    # Iniciar servicio Ollama (si no está corriendo)
    try {
        $ollamaProcess = Get-Process "ollama" -ErrorAction SilentlyContinue
        if (-not $ollamaProcess) {
            Write-Info "Iniciando servicio Ollama..."
            Start-Process "ollama" -ArgumentList "serve" -NoNewWindow
            Start-Sleep -Seconds 5
        } else {
            Write-Info "Servicio Ollama ya está corriendo"
        }
    } catch {
        Write-Warning "No se pudo iniciar automáticamente Ollama. Deberá iniciarlo manualmente."
    }

    # Descargar modelo requerido
    Write-Info "Descargando modelo Mistral..."
    ollama pull mistral:latest

    Write-Success "Ollama configurado con modelo Mistral"
} else {
    Write-Warning "Omitiendo instalación de Ollama (--SkipOllama especificado)"
}

# ============================================================================
# INSTALACIÓN Y CONFIGURACIÓN DE MONGODB (Windows)
# ============================================================================

if (-not $SkipMongoDB) {
    Write-Info "Instalando y configurando MongoDB para Windows..."

    # Verificar si MongoDB ya está instalado
    try {
        $mongoVersion = mongod --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Info "MongoDB ya está instalado"
        } else {
            throw "MongoDB no encontrado"
        }
    } catch {
        # Instalar MongoDB para Windows
        $mongoInstallerUrl = "https://fastdl.mongodb.org/windows/mongodb-windows-x86_64-7.0.4-signed.msi"
        $mongoInstaller = "$env:TEMP\mongodb-installer.msi"

        Write-Info "Descargando instalador de MongoDB..."
        Invoke-WebRequest -Uri $mongoInstallerUrl -OutFile $mongoInstaller

        Write-Info "Ejecutando instalador de MongoDB..."
        Start-Process "msiexec.exe" -ArgumentList "/i", "`"$mongoInstaller`"", "/quiet", "/norestart" -Wait
        Remove-Item $mongoInstaller -ErrorAction SilentlyContinue

        Write-Success "MongoDB instalado correctamente"
    }

    # Crear directorio de datos si no existe
    $mongoDataDir = "C:\data\db"
    if (-not (Test-Path $mongoDataDir)) {
        New-Item -ItemType Directory -Path $mongoDataDir -Force
    }

    # Iniciar MongoDB como servicio
    try {
        $mongoService = Get-Service -Name "MongoDB" -ErrorAction SilentlyContinue
        if (-not $mongoService) {
            Write-Warning "Servicio MongoDB no encontrado. Intentando iniciar manualmente..."
            Start-Process "mongod.exe" -ArgumentList "--dbpath", "`"C:\data\db`"", "--logpath", "`"C:\data\log\mongod.log`"" -NoNewWindow
            Start-Sleep -Seconds 3
        } else {
            if ((Get-Service -Name "MongoDB").Status -ne "Running") {
                Start-Service -Name "MongoDB"
            } else {
                Write-Info "Servicio MongoDB ya está corriendo"
            }
        }
    } catch {
        Write-Warning "No se pudo iniciar automáticamente MongoDB. Puede iniciarlo manualmente."
    }

    Write-Success "MongoDB configurado"
} else {
    Write-Warning "Omitiendo instalación de MongoDB (--SkipMongoDB especificado)"
}

# ============================================================================
# CONFIGURACIÓN DEL PROYECTO
# ============================================================================

Write-Info "Configurando proyecto..."

# Crear directorio de alertas si no existe
if (-not (Test-Path "alerts")) {
    New-Item -ItemType Directory -Path "alerts"
}

# Verificar permisos de escritura en logs del sistema
$systemLogsPath = "C:\Windows\System32\winevt\Logs"
if (Test-Path $systemLogsPath) {
    try {
        $testFile = Join-Path $systemLogsPath "test_write.tmp"
        New-Item -ItemType File -Path $testFile -Force -ErrorAction Stop
        Remove-Item $testFile -ErrorAction SilentlyContinue
        Write-Success "Permisos de escritura en logs del sistema verificados"
    } catch {
        Write-Warning "No tiene permisos de escritura en logs del sistema"
        Write-Info "Algunos logs pueden no estar disponibles para el análisis"
    }
}

# ============================================================================
# VERIFICACIÓN DE INSTALACIÓN
# ============================================================================

Write-Info "Verificando instalación..."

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
except Exception as e:
    print(f'❌ No se puede conectar con Ollama API: {e}')

# Probar MongoDB
try:
    client = pymongo.MongoClient('mongodb://localhost:27017/', serverSelectionTimeoutMS=5000)
    client.admin.command('ping')
    print('✅ MongoDB conectado correctamente')
except Exception as e:
    print(f'❌ Error conectando con MongoDB: {e}')
"

# ============================================================================
# CREAR SCRIPTS DE INICIO AUTOMÁTICO (Opcional)
# ============================================================================

if (-not $OnlyDependencies) {
    Write-Info "Creando scripts de inicio automático..."

    # Crear script de inicio para escritorio
    $desktopScript = @"
@echo off
echo Activando entorno Conda y ejecutando SOC OLLAMA...
call conda activate $CondaEnv
if %errorlevel% neq 0 (
    echo Error activando entorno Conda
    pause
    exit /b 1
)
echo Iniciando interfaz gráfica de SOC OLLAMA...
python gui_log_analyzer.py
pause
"@

    $desktopScript | Out-File -FilePath "start_soc_ollama.bat" -Encoding ASCII

    Write-Success "Script de inicio creado: start_soc_ollama.bat"
}

# ============================================================================
# INFORMACIÓN FINAL
# ============================================================================

Write-Success "¡Instalación completada exitosamente!"
Write-Host ""
Write-Host "================================================================="
Write-Host "              SOC OLLAMA - Instalación Windows Completa"
Write-Host "================================================================="
Write-Host ""
Write-Host "📋 Servicios instalados:"
Write-Host "   • Python $PythonVersion (en entorno conda: $CondaEnv)"
if (-not $SkipOllama) {
    Write-Host "   • Ollama con modelo Mistral"
}
if (-not $SkipMongoDB) {
    Write-Host "   • MongoDB 7.0"
}
Write-Host "   • Todas las dependencias Python"
Write-Host ""
Write-Host "🚀 Para usar el sistema:"
Write-Host "   1. Activar el entorno: conda activate $CondaEnv"
Write-Host "   2. Ejecutar interfaz gráfica: python gui_log_analyzer.py"
Write-Host "   3. O ejecutar CLI: python realtime_log_analyzer.py"
Write-Host ""
Write-Host "⚙️ Configuración:"
Write-Host "   • Archivo de configuración: config.yml"
Write-Host "   • Logs de alertas: ./alerts/"
Write-Host "   • Base de datos MongoDB: soc_logs -> log_anomalies"
Write-Host ""
Write-Host "🛠️ Comandos útiles:"
Write-Host "   • Ver logs del sistema: python log_file_scanner.py"
Write-Host "   • Probar formateador: python test_alert_formatter.py"
Write-Host "   • Inicio rápido: double-click start_soc_ollama.bat"
Write-Host ""
Write-Host "================================================================="
Write-Info "¡El sistema SOC OLLAMA está listo para usar!"

# ============================================================================
# SERVICIOS ADICIONALES PARA WINDOWS
# ============================================================================

Write-Info "Configurando servicios adicionales para Windows..."

# Crear script para iniciar servicios automáticamente
$servicesScript = @"
@echo off
echo Iniciando servicios para SOC OLLAMA...

REM Iniciar Ollama si no está corriendo
tasklist /FI "IMAGENAME eq ollama.exe" 2>NUL | find /I /N "ollama.exe">NUL
if "%ERRORLEVEL%"=="1" (
    echo Iniciando Ollama...
    start "Ollama" ollama serve
    timeout /t 3 /nobreak > NUL
)

REM Iniciar MongoDB si no está corriendo
tasklist /FI "IMAGENAME eq mongod.exe" 2>NUL | find /I /N "mongod.exe">NUL
if "%ERRORLEVEL%"=="1" (
    echo Iniciando MongoDB...
    start "MongoDB" mongod --dbpath "C:\data\db" --logpath "C:\data\log\mongod.log"
    timeout /t 3 /nobreak > NUL
)

echo Servicios iniciados correctamente.
echo Puede cerrar esta ventana.
"@

$servicesScript | Out-File -FilePath "start_services.bat" -Encoding ASCII

Write-Success "Script de servicios creado: start_services.bat"

Write-Host ""
Write-Host "💡 SUGERENCIA: Ejecute 'start_services.bat' antes de usar el sistema"
Write-Host "   para asegurar que todos los servicios estén disponibles."
Write-Host ""
