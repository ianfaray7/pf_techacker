"""
Testes para o scanner de vulnerabilidades
"""

import pytest
import asyncio
from src.scanner import WebSecurityScanner, SeverityLevel, Vulnerability


@pytest.mark.asyncio
async def test_scanner_initialization():
    """Testa inicialização do scanner"""
    scanner = WebSecurityScanner("https://example.com")
    assert scanner.target_url == "https://example.com"
    assert scanner.max_depth == 2
    assert len(scanner.vulnerabilities) == 0


@pytest.mark.asyncio
async def test_invalid_url():
    """Testa URL inválida"""
    scanner = WebSecurityScanner("invalid-url")
    result = await scanner.scan()
    assert result['status'] == 'error'


@pytest.mark.asyncio
async def test_vulnerability_creation():
    """Testa criação de vulnerabilidade"""
    vuln = Vulnerability(
        type="SQL Injection",
        severity=SeverityLevel.CRITICAL,
        url="https://example.com",
        parameter="id",
        payload="' OR '1'='1",
        description="SQL Injection detectada",
        mitigation="Use prepared statements"
    )
    
    assert vuln.type == "SQL Injection"
    assert vuln.severity == SeverityLevel.CRITICAL
    assert vuln.parameter == "id"


def test_sql_payloads():
    """Testa payloads SQL"""
    scanner = WebSecurityScanner("https://example.com")
    assert len(scanner.sql_payloads) > 0
    assert "' OR '1'='1" in scanner.sql_payloads


def test_xss_payloads():
    """Testa payloads XSS"""
    scanner = WebSecurityScanner("https://example.com")
    assert len(scanner.xss_payloads) > 0
    assert any("script" in payload.lower() for payload in scanner.xss_payloads)


@pytest.mark.asyncio
async def test_statistics_calculation():
    """Testa cálculo de estatísticas"""
    scanner = WebSecurityScanner("https://example.com")
    
    # Adiciona vulnerabilidades de teste
    scanner.vulnerabilities.append(Vulnerability(
        type="SQL Injection",
        severity=SeverityLevel.CRITICAL,
        url="https://example.com",
        description="Test"
    ))
    
    scanner.vulnerabilities.append(Vulnerability(
        type="XSS",
        severity=SeverityLevel.HIGH,
        url="https://example.com",
        description="Test"
    ))
    
    stats = scanner._calculate_statistics()
    
    assert stats['total'] == 2
    assert stats['by_severity']['critical'] == 1
    assert stats['by_severity']['high'] == 1
    assert stats['risk_score'] > 0
