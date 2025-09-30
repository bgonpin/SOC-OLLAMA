# 🔍 SOC OLLAMA - Sistema Avanzado de Análisis de Logs

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Ollama](https://img.shields.io/badge/Ollama-Latest-orange.svg)](https://ollama.ai/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Required-yellow.svg)](https://www.mongodb.com/)

## 📋 Descripción General

**SOC OLLAMA** es un sistema avanzado de análisis de logs para Centro de Operaciones de Seguridad (SOC) que utiliza inteligencia artificial para detectar anomalías y amenazas de seguridad en los logs del sistema. Desarrollado con tecnologías modernas incluyendo PySide6 para la interfaz gráfica, Ollama para análisis con IA, y MongoDB para almacenamiento de datos.

## ✨ Características Principales

### 🔍 **Análisis Inteligente de Logs**
- **Detección con IA**: Utiliza modelos de Ollama para identificar anomalías de seguridad y actividades sospechosas
- **Procesamiento Multi-Fuente**: Escanea automáticamente `/var/log` y subdirectorios para cobertura completa
- **Monitoreo en Tiempo Real**: Análisis continuo con períodos de cooldown configurables
- **Procesamiento por Lotes**: Procesamiento eficiente de grandes volúmenes de logs con tamaños de lote personalizables

### 🎨 **Interfaz de Usuario Moderna**
- **GUI PySide6**: Interfaz gráfica hermosa y responsiva con tema oscuro
- **Panel de Tiempo Real**: Monitoreo de logs en vivo y visualización de anomalías
- **Navegador de Datos Históricos**: Capacidades avanzadas de filtrado y búsqueda de anomalías pasadas
- **Panel de Estadísticas**: Métricas completas e indicadores de rendimiento del sistema

### 💾 **Gestión Avanzada de Datos**
- **Integración MongoDB**: Almacenamiento escalable para logs y anomalías con consultas avanzadas
- **Formateo de Alertas**: Reportes de alertas profesionales con formato de caja Unicode
- **Exportación JSON**: Exportación estructurada de datos para integración con otras herramientas de seguridad
- **Deduplicación**: Deduplicación de logs basada en SHA512 para evitar procesamiento redundante

### 🔧 **Configuración Flexible**
- **Configuración YAML**: Archivo de configuración fácil de modificar
- **Múltiples Fuentes de Logs**: Soporte para auth.log, syslog, kern.log y archivos personalizados
- **Modelos de IA Personalizables**: Soporte para diferentes modelos de Ollama
- **Arquitectura Extensible**: Diseño basado en plugins para fácil adición de características

## 🏗️ Arquitectura

```
┌─────────────────────────────────────────────────────────────────┐
│                    Sistema SOC OLLAMA                          │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │   Interfaz  │  │   Línea de  │  │   Pruebas   │             │
│  │   Gráfica   │  │   Comando   │  │   y Utils   │             │
│  └─────────────┘  └─────────────┘  └─────────────┘             │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │  Formateo   │  │   MongoDB   │  │   Ollama    │             │
│  │   de        │  │   Handler   │  │     IA      │             │
│  │  Alertas    │  └─────────────┘  └─────────────┘             │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │  Escáner    │  │  Detección  │  │   Tiempo    │             │
│  │   de Logs   │  │  de Patrones│  │    Real     │             │
│  └─────────────┘  └─────────────┘  └─────────────┘             │
├─────────────────────────────────────────────────────────────────┤
│                   Fuentes de Logs del Sistema                  │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │ /var/log/   │  │  Logs de    │  │   Logs      │             │
│  │  auth.log   │  │  Servicios  │  │ Personaliz. │             │
│  └─────────────┘  └─────────────┘  └─────────────┘             │
└─────────────────────────────────────────────────────────────────┘
```

## 🚀 Inicio Rápido

### Prerrequisitos

- **Python 3.8+**
- **Ollama** (ejecutándose localmente en puerto 11434)
- **MongoDB** (ejecutándose localmente en puerto 27017)
- **PySide6** para funcionalidad de interfaz gráfica
- **PyMongo** para integración con MongoDB
- **PyYAML** para configuración
- **Requests** para comunicación API

### Instalación

1. **Clonar el repositorio:**
   ```bash
   git clone https://github.com/yourusername/soc-ollama.git
   cd soc-ollama
   ```

2. **Instalar dependencias de Python:**
   ```bash
   pip install -r requirements.txt
   ```

   **Dependencias principales:**
   - `requests` - Comunicación HTTP con Ollama API
   - `PyYAML` - Manejo de configuración YAML
   - `pymongo` - Integración con MongoDB
   - `PySide6` - Framework para interfaz gráfica (opcional)

3. **Instalar y ejecutar Ollama:**
   ```bash
   # Instalar Ollama (Ubuntu/Debian)
   curl -fsSL https://ollama.ai/install.sh | sh

   # Descargar el modelo requerido
   ollama pull mistral:latest
   ```

4. **Instalar y ejecutar MongoDB:**
   ```bash
   # Ubuntu/Debian
   sudo apt-get install mongodb
   sudo systemctl start mongodb
   ```

5. **Configurar el sistema:**
   ```bash
   # Editar archivo de configuración
   nano config.yml
   ```

## ⚙️ Configuración

El archivo `config.yml` contiene toda la configuración del sistema:

```yaml
log_sources:
  mode: "auto"  # "auto" para descubrimiento automático, "manual" para rutas específicas
  paths: []     # Dejar vacío para modo automático

model:
  name: "mistral:latest"  # Modelo de Ollama a utilizar
  timeout: 120           # Timeout de solicitud en segundos

anomaly_detection:
  batch_size: 10        # Líneas a procesar por lote
  cooldown_seconds: 15  # Tiempo de espera entre ciclos de análisis

output:
  alerts_dir: "./alerts"  # Directorio para archivos de alertas
  mongodb:
    host: "localhost"
    port: 27017
    database: "soc_logs"
    collection: "log_anomalies"
    username: ""  # Autenticación opcional
    password: ""  # Autenticación opcional
```

## 📖 Uso

### Interfaz Gráfica (Recomendada)

```bash
python gui_log_analyzer.py
```

La interfaz gráfica proporciona:
- **Monitoreo de logs en tiempo real**
- **Navegador interactivo de anomalías**
- **Filtrado y búsqueda avanzada**
- **Panel de estadísticas y métricas**
- **Gestión de configuración**

### Interfaz de Línea de Comandos

```bash
# Uso básico
python realtime_log_analyzer.py

# Modo interfaz gráfica
python realtime_log_analyzer.py --gui
```

### Utilidad de Escáner de Logs

```bash
# Escanear y listar todos los archivos de log disponibles
python log_file_scanner.py
```

### Pruebas de Alertas

```bash
# Probar formateador de alertas con datos de ejemplo
python test_alert_formatter.py
```

## 🔧 Uso Avanzado

### Fuentes de Logs Personalizadas

Para monitorear archivos de log específicos, modificar `config.yml`:

```yaml
log_sources:
  mode: "manual"
  paths:
    - "/var/log/auth.log"
    - "/var/log/syslog"
    - "/var/log/apache2/access.log"
    - "/ruta/personalizada/aplicacion.log"
```

### Múltiples Modelos de IA

Puede usar diferentes modelos de Ollama cambiando la configuración:

```yaml
model:
  name: "llama2:13b"  # o "codellama:13b", "vicuna:13b", etc.
  timeout: 180        # Aumentar para modelos más grandes
```

### Autenticación MongoDB

Para entornos de producción con autenticación MongoDB:

```yaml
output:
  mongodb:
    host: "su-host-mongodb"
    port: 27017
    database: "soc_logs"
    collection: "log_anomalies"
    username: "su-usuario"
    password: "su-contraseña"
```

## 📊 Formatos de Salida

### Archivos de Alertas

Las anomalías se guardan como archivos JSON en el directorio `alerts/`:

```json
{
  "anomalies": [
    {
      "description": "Descripción técnica detallada de la anomalía",
      "severity": "ALTA",
      "priority": "INMEDIATA",
      "service": "lightdm",
      "event_type": "SECURITY",
      "technical_analysis": "Análisis técnico profundo...",
      "risk_assessment": "Evaluación de riesgos...",
      "mitigation_strategy": "Pasos de mitigación...",
      "recommendations": "Recomendaciones específicas...",
      "monitoring": "Indicadores adicionales a monitorear..."
    }
  ]
}
```

### Alertas Formateadas

El sistema genera alertas bellamente formateadas con Unicode:

```
═══════════════════════════════════════════════════════════════════
🚨 DETALLE TÉCNICO DE ANOMALÍA
═══════════════════════════════════════════════════════════════════
🔍 DESCRIPCIÓN TÉCNICA:
  [Descripción detallada en caja formateada]

📊 CLASIFICACIÓN:
  Severidad: ALTA    Prioridad: INMEDIATA    Servicio: lightdm

🔧 ANÁLISIS TÉCNICO:
  [Detalles del análisis técnico]

⚠️ EVALUACIÓN DE RIESGOS:
  [Detalles de evaluación de riesgos]

🛡️ ESTRATEGIA DE MITIGACIÓN:
  [Detalles de estrategia de mitigación]
═══════════════════════════════════════════════════════════════════
```

## 🛠️ Desarrollo

### Estructura del Proyecto

```
soc-ollama/
├── alert_formatter.py      # Formateo y visualización de alertas
├── gui_log_analyzer.py     # Aplicación GUI principal
├── realtime_log_analyzer.py # Interfaz de línea de comandos
├── log_file_scanner.py     # Utilidad de descubrimiento de logs
├── test_alert_formatter.py # Pruebas y validación
├── config.yml             # Configuración del sistema
├── prompt_template.txt    # Plantilla de prompt para IA
├── requirements.txt       # Dependencias de Python
├── README.md             # Este archivo
└── alerts/               # Archivos de alertas generados
```

### Agregando Nuevas Características

1. **Nuevas Fuentes de Logs**: Agregar patrones en los módulos de escáner
2. **Prompts de IA Personalizados**: Modificar `prompt_template.txt`
3. **Métricas Adicionales**: Extender la colección de estadísticas
4. **Nuevos Formatos de Salida**: Agregar formateadores en `alert_formatter.py`

### Pruebas

```bash
# Ejecutar todas las pruebas
python test_alert_formatter.py

# Probar componentes específicos
python -m pytest tests/  # Si pytest está disponible
```

## 🤝 Contribuyendo

¡Damos la bienvenida a contribuciones! Siga estos pasos:

1. **Fork** el repositorio
2. **Crear** una rama de características (`git checkout -b feature/caracteristica-increible`)
3. **Commit** sus cambios (`git commit -m 'Agregar característica increíble'`)
4. **Push** a la rama (`git push origin feature/caracteristica-increible`)
5. **Abrir** un Pull Request

### Guías de Contribución

- Seguir las guías de estilo PEP 8
- Agregar docstrings a nuevas funciones y clases
- Actualizar README.md para nuevas características
- Probar cambios exhaustivamente
- Mantener compatibilidad hacia atrás

## 📝 Licencia

Este proyecto está licenciado bajo la **Licencia MIT** - ver el archivo [LICENSE](LICENSE) para más detalles.

## 🙏 Reconocimientos

- **Ollama** por proporcionar excelentes capacidades de IA local
- **PySide6** por el hermoso framework de interfaz gráfica
- **MongoDB** por almacenamiento de datos escalable
- **Comunidad Python** por excelentes librerías y herramientas

## 📞 Soporte

Si encuentra problemas o tiene preguntas:

1. **Revisar** la página de [Issues](../../issues) para problemas similares
2. **Crear** un nuevo issue con información detallada
3. **Revisar** las [Discussions](../../discussions) para preguntas

## 🔄 Historial de Versiones

### v1.0.0
- Lanzamiento inicial
- Interfaces GUI y CLI
- Integración MongoDB
- Detección de anomalías con IA
- Escaneo comprehensivo de logs
- Formateo profesional de alertas

## 👨‍💻 Autor

**Nito**
- Entusiasta de ciberseguridad y desarrollador
- Apasionado por soluciones de seguridad con IA
- Enfocado en hacer las operaciones SOC más eficientes

---

<div align="center">

**⭐ ¡Si encuentra útil este proyecto, por favor dele una estrella!**

[![GitHub stars](https://img.shields.io/github/stars/yourusername/soc-ollama.svg?style=social&label=Star)](../../stargazers)
[![GitHub forks](https://img.shields.io/github/forks/yourusername/soc-ollama.svg?style=social&label=Fork)](../../network)
[![GitHub watchers](https://img.shields.io/github/watchers/yourusername/soc-ollama.svg?style=social&label=Watch)](../../watchers)

*Hecho con ❤️ para la comunidad de ciberseguridad*
</div>
