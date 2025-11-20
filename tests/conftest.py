"""
Configuração de testes pytest
"""

import pytest
import sys
from pathlib import Path

# Adiciona o diretório src ao path
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))


@pytest.fixture
def sample_scan_results():
    """Fixture com resultados de scan de exemplo"""
    return {
        "status": "success",
        "target": "https://example.com",
        "scan_id": "test_scan_123",
        "start_time": "2024-01-01T00:00:00",
        "end_time": "2024-01-01T00:10:00",
        "duration_seconds": 600,
        "urls_scanned": 10,
        "vulnerabilities": [
            {
                "type": "SQL Injection",
                "severity": "critical",
                "url": "https://example.com/login",
                "parameter": "username",
                "payload": "' OR '1'='1",
                "description": "SQL Injection vulnerability",
                "evidence": "SQL error in response",
                "mitigation": "Use prepared statements",
                "cwe": "CWE-89",
                "timestamp": "2024-01-01T00:05:00"
            },
            {
                "type": "XSS",
                "severity": "high",
                "url": "https://example.com/search",
                "parameter": "q",
                "payload": "<script>alert(1)</script>",
                "description": "Cross-Site Scripting",
                "evidence": "Payload reflected",
                "mitigation": "Sanitize input",
                "cwe": "CWE-79",
                "timestamp": "2024-01-01T00:07:00"
            }
        ],
        "statistics": {
            "total": 2,
            "by_severity": {
                "critical": 1,
                "high": 1,
                "medium": 0,
                "low": 0,
                "info": 0
            },
            "by_type": {
                "SQL Injection": 1,
                "XSS": 1
            },
            "risk_score": 85.0
        }
    }
