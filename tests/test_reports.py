"""
Testes para o gerador de relatórios
"""

import pytest
import json
from pathlib import Path
from datetime import datetime
from src.report_generator import ReportGenerator, generate_reports


def test_report_generator_initialization():
    """Testa inicialização do gerador"""
    sample_results = {
        "status": "success",
        "target": "https://example.com",
        "scan_id": "test_123",
        "vulnerabilities": [],
        "statistics": {
            "total": 0,
            "by_severity": {},
            "risk_score": 0
        }
    }
    
    generator = ReportGenerator(sample_results)
    assert generator.scan_results == sample_results
    assert generator.report_dir.exists()


def test_json_report_generation():
    """Testa geração de relatório JSON"""
    sample_results = {
        "status": "success",
        "target": "https://example.com",
        "scan_id": "test_json_123",
        "vulnerabilities": [],
        "statistics": {"total": 0}
    }
    
    generator = ReportGenerator(sample_results)
    json_path = generator.generate_json("test_json_123")
    
    assert Path(json_path).exists()
    
    with open(json_path, 'r') as f:
        data = json.load(f)
        assert data['target'] == "https://example.com"
    
    # Cleanup
    Path(json_path).unlink()


def test_markdown_report_generation():
    """Testa geração de relatório Markdown"""
    sample_results = {
        "status": "success",
        "target": "https://example.com",
        "scan_id": "test_md_123",
        "start_time": datetime.now().isoformat(),
        "duration_seconds": 10.5,
        "urls_scanned": 5,
        "vulnerabilities": [{
            "type": "SQL Injection",
            "severity": "critical",
            "url": "https://example.com/test",
            "description": "Test vulnerability"
        }],
        "statistics": {
            "total": 1,
            "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
            "by_type": {"SQL Injection": 1},
            "risk_score": 85.0
        }
    }
    
    generator = ReportGenerator(sample_results)
    md_path = generator.generate_markdown("test_md_123")
    
    assert Path(md_path).exists()
    
    with open(md_path, 'r') as f:
        content = f.read()
        assert "SQL Injection" in content
        assert "https://example.com" in content
    
    # Cleanup
    Path(md_path).unlink()


def test_html_report_generation():
    """Testa geração de relatório HTML"""
    sample_results = {
        "status": "success",
        "target": "https://example.com",
        "scan_id": "test_html_123",
        "start_time": datetime.now().isoformat(),
        "vulnerabilities": [],
        "statistics": {"total": 0, "by_severity": {}, "risk_score": 0}
    }
    
    generator = ReportGenerator(sample_results)
    html_path = generator.generate_html("test_html_123")
    
    assert Path(html_path).exists()
    
    with open(html_path, 'r') as f:
        content = f.read()
        assert "<!DOCTYPE html>" in content
        assert "example.com" in content
    
    # Cleanup
    Path(html_path).unlink()


def test_csv_report_generation():
    """Testa geração de relatório CSV"""
    sample_results = {
        "status": "success",
        "vulnerabilities": [{
            "type": "XSS",
            "severity": "high",
            "url": "https://example.com",
            "parameter": "search",
            "payload": "<script>alert(1)</script>",
            "description": "XSS found",
            "evidence": "Payload reflected",
            "mitigation": "Sanitize input",
            "cwe": "CWE-79",
            "timestamp": datetime.now().isoformat()
        }],
        "statistics": {}
    }
    
    generator = ReportGenerator(sample_results)
    csv_path = generator.generate_csv("test_csv_123")
    
    assert Path(csv_path).exists()
    
    with open(csv_path, 'r') as f:
        content = f.read()
        assert "XSS" in content
        assert "search" in content
    
    # Cleanup
    Path(csv_path).unlink()
