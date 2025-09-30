#!/usr/bin/env python3
"""
Script de prueba para el formateador de alertas - SOC OLLAMA
Script para probar y validar el funcionamiento del formateador de alertas

Author: Nito
"""

import json
import sys
import os

# Agregar el directorio actual al path para importar módulos
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from alert_formatter import AlertFormatter, format_alert_box

def test_alert_formatter():
    """Prueba el formateador de alertas con datos de ejemplo"""

    # Datos de ejemplo de anomalía
    sample_anomaly = {
        "description": "Se ha detectado una serie de intentos repetidos y fracasados de autenticación del usuario 'nito' en el trabajo lightdm. Esto puede indicar que alguien está tratando de acceder al sistema con credenciales incorrectas.",
        "technical_analysis": "La anomalía se ha detectado en los logs /var/log/auth.log y representa intentos repetidos de autenticación fallida en el trabajo lightdm por parte del usuario 'nito'. Esto sugiere que alguien está tratando de acceder al sistema con credenciales incorrectas.",
        "risk_assessment": "La anomalía representa un riesgo para la confidencialidad y disponibilidad del sistema, ya que si el intento de acceso no es legítimo puede comprometer la seguridad del sistema y reducir su disponibilidad.",
        "mitigation_strategy": "Se recomienda implementar una monitoreo adicional para detectar intentos repetidos de autenticación fallida en el trabajo lightdm. También se recomienda validar la configuración de seguridad del sistema y verificar que los usuarios solo tengan acceso permitido.",
        "severity": "ALTA",
        "priority": "INMEDIATA",
        "service": "lightdm",
        "event_type": "SECURITY",
        "recommendations": "Verificar la configuración de seguridad del sistema y restringir acceso solo a los usuarios permitidos.",
        "monitoring": "Monitoreo adicional para detectar intentos repetidos de autenticación fallida en el trabajo lightdm.",
        "timestamp": "[15:21:35]",
        "ip": "unset",
        "user": "nito"
    }

    print("=== PRUEBA DEL FORMATEADOR DE ALERTAS ===\n")

    # Probar formateador con diferentes anchos
    for width in [80, 100, 120, 140]:
        print(f"\n{'='*60}")
        print(f"PRUEBA CON ANCHO: {width}")
        print('='*60)

        formatter = AlertFormatter(width=width)
        formatted_alert = formatter.format_alert(sample_anomaly)
        print(formatted_alert)
        print("\n")

    # Probar función de conveniencia
    print(f"{'='*60}")
    print("PRUEBA DE FUNCIÓN DE CONVENIENCIA")
    print('='*60)

    formatted_simple = format_alert_box(sample_anomaly, width=120)
    print(formatted_simple)

    print(f"\n{'='*60}")
    print("✅ PRUEBA COMPLETADA EXITOSAMENTE")
    print('='*60)

def test_with_real_alert_file():
    """Prueba con un archivo de alerta real si existe"""
    alert_files = [f for f in os.listdir('alerts') if f.startswith('alert_') and f.endswith('.json')]

    if alert_files:
        print(f"\n{'='*60}")
        print("PRUEBA CON ARCHIVO DE ALERTA REAL")
        print('='*60)

        # Usar el archivo más reciente
        latest_alert = max(alert_files, key=lambda f: os.path.getctime(os.path.join('alerts', f)))
        alert_path = os.path.join('alerts', latest_alert)

        print(f"Usando archivo: {alert_path}")

        formatter = AlertFormatter(width=120)
        formatted = formatter.format_alert_from_file(alert_path)
        print(formatted)
    else:
        print("\n⚠️ No se encontraron archivos de alerta reales para probar")

if __name__ == "__main__":
    test_alert_formatter()
    test_with_real_alert_file()
