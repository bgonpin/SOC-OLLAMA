#!/usr/bin/env python3
"""
Formateador de Alertas para SOC OLLAMA
Formatea las alertas de anomalías en un formato visual atractivo con caracteres Unicode.

Author: Nito
"""

import json
import os
from datetime import datetime
from typing import Dict, Any, Optional

class AlertFormatter:
    """Clase para formatear alertas de anomalías en formato de caja."""

    # Caracteres para dibujar las cajas
    HORIZONTAL = "═"
    # Los demás caracteres Unicode han sido eliminados según solicitud

    def __init__(self, width: int = 120):
        """
        Inicializa el formateador.

        Args:
            width: Ancho de la caja de alerta
        """
        self.width = width

    def _create_line(self, content: str = "", align: str = "left") -> str:
        """Crea una línea formateada dentro de la caja."""
        if align == "center":
            return f"  {content.center(self.width - 4)}  "
        elif align == "right":
            return f"  {content.rjust(self.width - 4)}  "
        else:
            return f"  {content.ljust(self.width - 4)}  "

    def _create_separator(self) -> str:
        """Crea una línea separadora."""
        return f"{self.HORIZONTAL * self.width}"

    def _create_title_line(self, title: str, emoji: str = "") -> str:
        """Crea la línea del título."""
        title_content = f" {emoji} {title} "
        return f"  {title_content.center(self.width - 4)}  "

    def _wrap_text(self, text: str, max_length: int = None) -> str:
        """Ajusta el texto al ancho especificado."""
        if max_length is None:
            max_length = self.width - 4

        if len(text) <= max_length:
            return text

        words = text.split()
        lines = []
        current_line = ""

        for word in words:
            if len(current_line + word) <= max_length:
                current_line += word + " "
            else:
                if current_line:
                    lines.append(current_line.strip())
                current_line = word + " "

        if current_line:
            lines.append(current_line.strip())

        return "\n".join(lines)

    def format_alert(self, anomaly: Dict[str, Any], alert_file: str = None) -> str:
        """
        Formatea una anomalía en el formato de caja especificado.

        Args:
            anomaly: Diccionario con los datos de la anomalía
            alert_file: Nombre del archivo de alerta (opcional)

        Returns:
            String formateado con la caja de alerta
        """
        lines = []

        # Línea superior
        lines.append(f"{self.HORIZONTAL * self.width}")

        # Título principal
        title = "🚨 DETALLE TÉCNICO DE ANOMALÍA"
        lines.append(self._create_title_line(title))

        # Separador
        lines.append(self._create_separator())

        # Descripción técnica
        lines.append(self._create_line("🔍 DESCRIPCIÓN TÉCNICA:", "left"))
        description = anomaly.get('description', 'No disponible')
        wrapped_desc = self._wrap_text(description)
        for line in wrapped_desc.split('\n'):
            lines.append(self._create_line(f"  {line}"))

        lines.append(self._create_line())  # Línea vacía

        # Clasificación
        lines.append(self._create_line("📊 CLASIFICACIÓN:", "left"))
        severity = anomaly.get('severity', 'DESCONOCIDA')
        priority = anomaly.get('priority', 'DESCONOCIDA')
        service = anomaly.get('service', 'DESCONOCIDO')
        event_type = anomaly.get('event_type', 'DESCONOCIDO')

        classification = f"Severidad: {severity}          Prioridad: {priority}     Servicio: {service}           Tipo: {event_type}"
        lines.append(self._create_line(classification))

        lines.append(self._create_line())  # Línea vacía

        # Análisis técnico
        lines.append(self._create_line("🔧 ANÁLISIS TÉCNICO:", "left"))
        technical_analysis = anomaly.get('technical_analysis', 'No disponible')
        wrapped_analysis = self._wrap_text(technical_analysis)
        for line in wrapped_analysis.split('\n'):
            lines.append(self._create_line(f"  {line}"))

        lines.append(self._create_line())  # Línea vacía

        # Evaluación de riesgos
        lines.append(self._create_line("⚠️ EVALUACIÓN DE RIESGOS:", "left"))
        risk_assessment = anomaly.get('risk_assessment', 'No disponible')
        wrapped_risk = self._wrap_text(risk_assessment)
        for line in wrapped_risk.split('\n'):
            lines.append(self._create_line(f"  {line}"))

        lines.append(self._create_line())  # Línea vacía

        # Estrategia de mitigación
        lines.append(self._create_line("🛡️ ESTRATEGIA DE MITIGACIÓN:", "left"))
        mitigation_strategy = anomaly.get('mitigation_strategy', 'No disponible')
        wrapped_mitigation = self._wrap_text(mitigation_strategy)
        for line in wrapped_mitigation.split('\n'):
            lines.append(self._create_line(f"  {line}"))

        lines.append(self._create_line())  # Línea vacía

        # Recomendaciones técnicas
        lines.append(self._create_line("💡 RECOMENDACIONES TÉCNICAS:", "left"))
        recommendations = anomaly.get('recommendations', 'No disponible')
        wrapped_recommendations = self._wrap_text(recommendations)
        for line in wrapped_recommendations.split('\n'):
            lines.append(self._create_line(f"  {line}"))

        lines.append(self._create_line())  # Línea vacía

        # Monitoreo adicional
        lines.append(self._create_line("👁️ MONITOREO ADICIONAL:", "left"))
        monitoring = anomaly.get('monitoring', 'No disponible')
        wrapped_monitoring = self._wrap_text(monitoring)
        for line in wrapped_monitoring.split('\n'):
            lines.append(self._create_line(f"  {line}"))

        lines.append(self._create_line())  # Línea vacía

        # Información de origen
        lines.append(self._create_line("📋 INFORMACIÓN DE ORIGEN:", "left"))

        # Obtener información de origen con valores por defecto mejorados
        file_name = alert_file if alert_file else anomaly.get('source', 'Base de datos MongoDB')
        timestamp = anomaly.get('timestamp', 'No disponible')
        ip = anomaly.get('ip', 'No disponible')
        user = anomaly.get('user', 'No disponible')

        # Formatear timestamp si es un objeto datetime
        if isinstance(timestamp, datetime):
            timestamp = timestamp.strftime('%Y-%m-%d %H:%M:%S')
        elif isinstance(timestamp, str) and timestamp not in ['No disponible', 'N/A', '']:
            # Si es string, intentar formatear si parece un ISO format
            try:
                if 'T' in timestamp:
                    dt_obj = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    timestamp = dt_obj.strftime('%Y-%m-%d %H:%M:%S')
            except:
                pass  # Mantener el valor original si no se puede formatear

        source_info = f"Archivo: {file_name}                         Timestamp: {timestamp}               IP: {ip}          Usuario: {user}"
        lines.append(self._create_line(source_info))

        lines.append(self._create_line())  # Línea vacía

        # Datos completos JSON
        lines.append(self._create_line("📄 DATOS COMPLETOS (JSON):", "left"))

        # Formatear JSON de manera legible (conversión segura de tipos)
        try:
            # Crear copia segura del diccionario para serialización JSON
            safe_anomaly = self._make_json_safe(anomaly)
            json_str = json.dumps(safe_anomaly, indent=2, ensure_ascii=False, default=str)
            json_lines = json_str.split('\n')
            for json_line in json_lines:
                lines.append(self._create_line(f"  {json_line}"))
        except Exception as e:
            lines.append(self._create_line(f"  Error al formatear JSON: {str(e)}"))

        # Línea inferior
        lines.append(f"{self.HORIZONTAL * self.width}")

        return "\n".join(lines)

    def _make_json_safe(self, obj: Any) -> Any:
        """
        Convierte objetos no serializables a tipos JSON-safe.

        Args:
            obj: Objeto a convertir

        Returns:
            Objeto con tipos JSON-safe
        """
        if isinstance(obj, dict):
            return {key: self._make_json_safe(value) for key, value in obj.items()}
        elif isinstance(obj, list):
            return [self._make_json_safe(item) for item in obj]
        elif isinstance(obj, datetime):
            return obj.isoformat()
        elif isinstance(obj, (int, float, str, bool)) or obj is None:
            return obj
        else:
            # Convertir cualquier otro tipo a string
            return str(obj)

    def format_alert_from_file(self, alert_file_path: str) -> str:
        """
        Formatea una alerta desde un archivo JSON.

        Args:
            alert_file_path: Ruta al archivo de alerta

        Returns:
            String formateado con la caja de alerta
        """
        try:
            with open(alert_file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

            anomalies = data.get('anomalies', [])
            if not anomalies:
                return f"No se encontraron anomalías en {alert_file_path}"

            # Si hay múltiples anomalías, formatear la primera
            anomaly = anomalies[0]
            filename = os.path.basename(alert_file_path)

            return self.format_alert(anomaly, filename)

        except Exception as e:
            return f"Error al procesar archivo {alert_file_path}: {str(e)}"

    def format_multiple_anomalies(self, alert_file_path: str) -> str:
        """
        Formatea múltiples anomalías desde un archivo JSON.

        Args:
            alert_file_path: Ruta al archivo de alerta

        Returns:
            String formateado con múltiples cajas de alerta
        """
        try:
            with open(alert_file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

            anomalies = data.get('anomalies', [])
            if not anomalies:
                return f"No se encontraron anomalías en {alert_file_path}"

            filename = os.path.basename(alert_file_path)
            formatted_alerts = []

            for i, anomaly in enumerate(anomalies, 1):
                # Crear separador entre anomalías múltiples
                if i > 1:
                    formatted_alerts.append("\n" + "="*self.width + "\n")

                # Crear título numerado para múltiples anomalías
                title = f"🚨 ANOMALÍA #{i} - DETALLE TÉCNICO"
                anomaly_copy = anomaly.copy()
                formatted_alerts.append(self.format_alert(anomaly_copy, filename))

            return "\n".join(formatted_alerts)

        except Exception as e:
            return f"Error al procesar archivo {alert_file_path}: {str(e)}"


def format_alert_box(anomaly: Dict[str, Any], width: int = 120) -> str:
    """
    Función de conveniencia para formatear una sola anomalía.

    Args:
        anomaly: Diccionario con los datos de la anomalía
        width: Ancho de la caja

    Returns:
        String formateado con la caja de alerta
    """
    formatter = AlertFormatter(width)
    return formatter.format_alert(anomaly)


def format_alert_from_file(alert_file_path: str, width: int = 120) -> str:
    """
    Función de conveniencia para formatear una alerta desde archivo.

    Args:
        alert_file_path: Ruta al archivo de alerta
        width: Ancho de la caja

    Returns:
        String formateado con la caja de alerta
    """
    formatter = AlertFormatter(width)
    return formatter.format_alert_from_file(alert_file_path)


def print_formatted_alert(anomaly: Dict[str, Any], width: int = 120):
    """
    Imprime una anomalía formateada en consola.

    Args:
        anomaly: Diccionario con los datos de la anomalía
        width: Ancho de la caja
    """
    print(format_alert_box(anomaly, width))


if __name__ == "__main__":
    # Ejemplo de uso
    import sys

    if len(sys.argv) > 1:
        alert_file = sys.argv[1]
        formatter = AlertFormatter()
        formatted = formatter.format_alert_from_file(alert_file)
        print(formatted)
    else:
        print("Uso: python alert_formatter.py <archivo_alerta.json>")
        print("Ejemplo: python alert_formatter.py alerts/alert_1234567890.json>")
