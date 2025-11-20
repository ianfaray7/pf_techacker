"""
Gerador de Relatórios de Segurança
Gera relatórios em múltiplos formatos (JSON, CSV, Markdown, HTML)
"""

import json
import csv
from datetime import datetime
from typing import Dict, Any, List
from pathlib import Path
import io
import copy


# Mitigations helpers (try local import, fallback to no-op wrappers)
try:
    # when running from src/ as CWD this will succeed
    from mitigations import get_mitigation_text, get_mitigation_html
except Exception:
    try:
        # when package context is present
        from .mitigations import get_mitigation_text, get_mitigation_html  # type: ignore
    except Exception:
        def get_mitigation_text(v):
            return v.get('mitigation', 'N/A') or 'N/A'

        def get_mitigation_html(v):
            return f"<div>{v.get('mitigation','N/A')}</div>"


class ReportGenerator:
    """Gera relatórios de vulnerabilidades em múltiplos formatos"""
    
    def __init__(self, scan_results: Dict[str, Any]):
        self.scan_results = scan_results
        self.report_dir = Path("reports")
        self.report_dir.mkdir(exist_ok=True)
    
    def generate_all_formats(self, scan_id: str = None) -> Dict[str, str]:
        """Gera relatórios em todos os formatos disponíveis"""
        if not scan_id:
            scan_id = self.scan_results.get('scan_id', f"scan_{int(datetime.now().timestamp())}")
        
        reports = {
            'json': self.generate_json(scan_id),
            'csv': self.generate_csv(scan_id),
            'markdown': self.generate_markdown(scan_id),
            'html': self.generate_html(scan_id)
        }
        
        return reports
    
    def generate_json(self, scan_id: str) -> str:
        """Gera relatório em formato JSON"""
        filename = f"{scan_id}_report.json"
        filepath = self.report_dir / filename
        # Enriquecer vulnerabilidades com mitigações geradas pela política central
        results_copy = copy.deepcopy(self.scan_results)
        vulnerabilities = results_copy.get('vulnerabilities', [])
        for v in vulnerabilities:
            try:
                v['mitigation_enriched'] = get_mitigation_text(v)
            except Exception:
                v['mitigation_enriched'] = v.get('mitigation', 'N/A') or 'N/A'

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(results_copy, f, indent=2, ensure_ascii=False)

        return str(filepath)
    
    def generate_csv(self, scan_id: str) -> str:
        """Gera relatório em formato CSV"""
        filename = f"{scan_id}_report.csv"
        filepath = self.report_dir / filename
        
        vulnerabilities = self.scan_results.get('vulnerabilities', [])
        
        if not vulnerabilities:
            return str(filepath)
        
        fieldnames = ['type', 'severity', 'url', 'parameter', 'payload', 
                     'description', 'evidence', 'mitigation', 'cwe', 'timestamp']
        
        with open(filepath, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for vuln in vulnerabilities:
                row = {field: vuln.get(field, '') for field in fieldnames}
                # override mitigation with centralized text
                try:
                    row['mitigation'] = get_mitigation_text(vuln)
                except Exception:
                    row['mitigation'] = vuln.get('mitigation', '')
                writer.writerow(row)
        
        return str(filepath)
    
    def generate_markdown(self, scan_id: str) -> str:
        """Gera relatório em formato Markdown"""
        filename = f"{scan_id}_report.md"
        filepath = self.report_dir / filename
        
        md_content = self._build_markdown_content()
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(md_content)
        
        return str(filepath)
    
    def generate_html(self, scan_id: str) -> str:
        """Gera relatório em formato HTML"""
        filename = f"{scan_id}_report.html"
        filepath = self.report_dir / filename
        
        html_content = self._build_html_content()
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return str(filepath)
    
    def _build_markdown_content(self) -> str:
        """Constrói o conteúdo do relatório Markdown"""
        target = self.scan_results.get('target', 'N/A')
        stats = self.scan_results.get('statistics', {})
        vulnerabilities = self.scan_results.get('vulnerabilities', [])
        
        md = f"""# Relatório de Segurança Web

## Informações do Scan

- **Target URL**: {target}
- **Scan ID**: {self.scan_results.get('scan_id', 'N/A')}
- **Data/Hora**: {self.scan_results.get('start_time', 'N/A')}
- **Duração**: {self.scan_results.get('duration_seconds', 0):.2f} segundos
- **URLs Analisadas**: {self.scan_results.get('urls_scanned', 0)}

## Resumo Executivo

### Risk Score: {stats.get('risk_score', 0):.2f}/100

### Vulnerabilidades por Severidade

| Severidade | Quantidade |
|------------|-----------|
| 🔴 Critical | {stats.get('by_severity', {}).get('critical', 0)} |
| 🟠 High | {stats.get('by_severity', {}).get('high', 0)} |
| 🟡 Medium | {stats.get('by_severity', {}).get('medium', 0)} |
| 🟢 Low | {stats.get('by_severity', {}).get('low', 0)} |
| ℹ️ Info | {stats.get('by_severity', {}).get('info', 0)} |
| **Total** | **{stats.get('total', 0)}** |

### Vulnerabilidades por Tipo

"""
        # Adiciona tipos de vulnerabilidade
        by_type = stats.get('by_type', {})
        for vuln_type, count in sorted(by_type.items(), key=lambda x: x[1], reverse=True):
            md += f"- **{vuln_type}**: {count}\n"
        
        md += "\n## Vulnerabilidades Detalhadas\n\n"
        
        # Agrupa vulnerabilidades por severidade
        severity_order = ['critical', 'high', 'medium', 'low', 'info']
        
        for severity in severity_order:
            vulns_by_severity = [v for v in vulnerabilities if v.get('severity') == severity]
            
            if not vulns_by_severity:
                continue
            
            severity_emoji = {
                'critical': '🔴',
                'high': '🟠',
                'medium': '🟡',
                'low': '🟢',
                'info': 'ℹ️'
            }
            
            md += f"### {severity_emoji.get(severity, '')} {severity.upper()}\n\n"
            
            for idx, vuln in enumerate(vulns_by_severity, 1):
                md += f"#### {idx}. {vuln.get('type', 'Unknown')}\n\n"
                md += f"- **URL**: `{vuln.get('url', 'N/A')}`\n"
                
                if vuln.get('parameter'):
                    md += f"- **Parâmetro**: `{vuln.get('parameter')}`\n"
                
                if vuln.get('payload'):
                    md += f"- **Payload**: `{vuln.get('payload')}`\n"
                
                md += f"- **Descrição**: {vuln.get('description', 'N/A')}\n"
                
                if vuln.get('evidence'):
                    md += f"- **Evidência**: {vuln.get('evidence', 'N/A')[:200]}\n"
                
                md += f"- **CWE**: {vuln.get('cwe', 'N/A')}\n"
                # Use centralized mitigation text (fallback to vuln['mitigation'])
                try:
                    mit_text = get_mitigation_text(vuln)
                except Exception:
                    mit_text = vuln.get('mitigation', 'N/A')
                md += f"- **Mitigação**: {mit_text}\n"
                md += "\n---\n\n"
        
        md += """
## Recomendações Gerais

1. **Priorize vulnerabilidades CRITICAL e HIGH** - Estas representam riscos imediatos à segurança
2. **Implemente validação de entrada** - Valide e sanitize todos os inputs do usuário
3. **Use prepared statements** - Previne SQL Injection
4. **Configure security headers** - HSTS, CSP, X-Frame-Options, etc.
5. **Ative HTTPS** - Use certificados SSL/TLS válidos
6. **Remova informações sensíveis** - Não exponha versões de software, comentários com senhas, etc.
7. **Implemente proteção CSRF** - Use tokens em todos os formulários POST
8. **Realize auditorias regulares** - Execute scans de segurança periodicamente

## Próximos Passos

1. Revisar e validar todas as vulnerabilidades encontradas
2. Priorizar correções baseadas na severidade
3. Implementar correções seguindo as recomendações de mitigação
4. Realizar novo scan após correções para validação
5. Documentar todas as mudanças realizadas

---

*Relatório gerado automaticamente pela Ferramenta de Avaliação de Segurança de Aplicações Web*
"""
        
        return md
    
    def _build_html_content(self) -> str:
        """Constrói o conteúdo do relatório HTML"""
        target = self.scan_results.get('target', 'N/A')
        stats = self.scan_results.get('statistics', {})
        vulnerabilities = self.scan_results.get('vulnerabilities', [])
        
        html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Relatório de Segurança - {target}</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
            padding: 20px;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }}
        
        h1 {{
            color: #2c3e50;
            border-bottom: 3px solid #3498db;
            padding-bottom: 10px;
            margin-bottom: 30px;
        }}
        
        h2 {{
            color: #34495e;
            margin-top: 30px;
            margin-bottom: 15px;
        }}
        
        h3 {{
            color: #7f8c8d;
            margin-top: 20px;
            margin-bottom: 10px;
        }}
        
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }}
        
        .info-card {{
            background: #ecf0f1;
            padding: 15px;
            border-radius: 5px;
            border-left: 4px solid #3498db;
        }}
        
        .info-label {{
            font-weight: bold;
            color: #7f8c8d;
            font-size: 0.9em;
        }}
        
        .info-value {{
            color: #2c3e50;
            font-size: 1.1em;
            margin-top: 5px;
        }}
        
        .risk-score {{
            font-size: 3em;
            font-weight: bold;
            text-align: center;
            padding: 20px;
            border-radius: 10px;
            margin: 20px 0;
        }}
        
        .risk-low {{ background: #d4edda; color: #155724; }}
        .risk-medium {{ background: #fff3cd; color: #856404; }}
        .risk-high {{ background: #f8d7da; color: #721c24; }}
        
        .stats-table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        
        .stats-table th, .stats-table td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        
        .stats-table th {{
            background: #3498db;
            color: white;
            font-weight: bold;
        }}
        
        .stats-table tr:hover {{
            background: #f5f5f5;
        }}
        
        .severity-badge {{
            display: inline-block;
            padding: 5px 10px;
            border-radius: 3px;
            font-weight: bold;
            font-size: 0.85em;
        }}
        
        .severity-critical {{
            background: #dc3545;
            color: white;
        }}
        
        .severity-high {{
            background: #fd7e14;
            color: white;
        }}
        
        .severity-medium {{
            background: #ffc107;
            color: #000;
        }}
        
        .severity-low {{
            background: #28a745;
            color: white;
        }}
        
        .severity-info {{
            background: #17a2b8;
            color: white;
        }}
        
        .vulnerability-card {{
            background: #f8f9fa;
            border-left: 4px solid #6c757d;
            padding: 20px;
            margin: 15px 0;
            border-radius: 5px;
        }}
        
        .vulnerability-card.critical {{ border-left-color: #dc3545; }}
        .vulnerability-card.high {{ border-left-color: #fd7e14; }}
        .vulnerability-card.medium {{ border-left-color: #ffc107; }}
        .vulnerability-card.low {{ border-left-color: #28a745; }}
        .vulnerability-card.info {{ border-left-color: #17a2b8; }}
        
        .vuln-title {{
            font-size: 1.2em;
            font-weight: bold;
            color: #2c3e50;
            margin-bottom: 10px;
        }}
        
        .vuln-detail {{
            margin: 8px 0;
        }}
        
        .vuln-label {{
            font-weight: bold;
            color: #7f8c8d;
        }}
        
        code {{
            background: #e9ecef;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
            color: #c7254e;
        }}
        
        .recommendations {{
            background: #e7f3ff;
            border-left: 4px solid #3498db;
            padding: 20px;
            margin: 20px 0;
            border-radius: 5px;
        }}
        
        .recommendations ul {{
            margin-left: 20px;
            margin-top: 10px;
        }}
        
        .recommendations li {{
            margin: 5px 0;
        }}
        
        @media print {{
            body {{ background: white; }}
            .container {{ box-shadow: none; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Relatório de Segurança de Aplicação Web</h1>
        
        <h2>📊 Informações do Scan</h2>
        <div class="info-grid">
            <div class="info-card">
                <div class="info-label">Target URL</div>
                <div class="info-value">{target}</div>
            </div>
            <div class="info-card">
                <div class="info-label">Scan ID</div>
                <div class="info-value">{self.scan_results.get('scan_id', 'N/A')}</div>
            </div>
            <div class="info-card">
                <div class="info-label">Data/Hora</div>
                <div class="info-value">{self.scan_results.get('start_time', 'N/A')[:19]}</div>
            </div>
            <div class="info-card">
                <div class="info-label">Duração</div>
                <div class="info-value">{self.scan_results.get('duration_seconds', 0):.2f}s</div>
            </div>
            <div class="info-card">
                <div class="info-label">URLs Analisadas</div>
                <div class="info-value">{self.scan_results.get('urls_scanned', 0)}</div>
            </div>
            <div class="info-card">
                <div class="info-label">Total de Vulnerabilidades</div>
                <div class="info-value">{stats.get('total', 0)}</div>
            </div>
        </div>
        
        <h2>⚠️ Risk Score</h2>
        <div class="risk-score {self._get_risk_class(stats.get('risk_score', 0))}">
            {stats.get('risk_score', 0):.2f} / 100
        </div>
        
        <h2>📈 Estatísticas por Severidade</h2>
        <table class="stats-table">
            <thead>
                <tr>
                    <th>Severidade</th>
                    <th>Quantidade</th>
                    <th>Percentual</th>
                </tr>
            </thead>
            <tbody>
                <tr>
                    <td><span class="severity-badge severity-critical">CRITICAL</span></td>
                    <td>{stats.get('by_severity', {}).get('critical', 0)}</td>
                    <td>{self._calculate_percentage(stats.get('by_severity', {}).get('critical', 0), stats.get('total', 0))}%</td>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-high">HIGH</span></td>
                    <td>{stats.get('by_severity', {}).get('high', 0)}</td>
                    <td>{self._calculate_percentage(stats.get('by_severity', {}).get('high', 0), stats.get('total', 0))}%</td>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-medium">MEDIUM</span></td>
                    <td>{stats.get('by_severity', {}).get('medium', 0)}</td>
                    <td>{self._calculate_percentage(stats.get('by_severity', {}).get('medium', 0), stats.get('total', 0))}%</td>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-low">LOW</span></td>
                    <td>{stats.get('by_severity', {}).get('low', 0)}</td>
                    <td>{self._calculate_percentage(stats.get('by_severity', {}).get('low', 0), stats.get('total', 0))}%</td>
                </tr>
                <tr>
                    <td><span class="severity-badge severity-info">INFO</span></td>
                    <td>{stats.get('by_severity', {}).get('info', 0)}</td>
                    <td>{self._calculate_percentage(stats.get('by_severity', {}).get('info', 0), stats.get('total', 0))}%</td>
                </tr>
            </tbody>
        </table>
        
        <h2>🔍 Vulnerabilidades Detalhadas</h2>
"""
        
        # Agrupa e exibe vulnerabilidades
        severity_order = ['critical', 'high', 'medium', 'low', 'info']
        
        for severity in severity_order:
            vulns_by_severity = [v for v in vulnerabilities if v.get('severity') == severity]
            
            if not vulns_by_severity:
                continue
            
            html += f"<h3>{severity.upper()}</h3>"
            
            for vuln in vulns_by_severity:
                html += f"""
        <div class="vulnerability-card {severity}">
            <div class="vuln-title">
                <span class="severity-badge severity-{severity}">{severity.upper()}</span>
                {vuln.get('type', 'Unknown')}
            </div>
            <div class="vuln-detail">
                <span class="vuln-label">URL:</span> <code>{vuln.get('url', 'N/A')}</code>
            </div>
"""
                if vuln.get('parameter'):
                    html += f"""
            <div class="vuln-detail">
                <span class="vuln-label">Parâmetro:</span> <code>{vuln.get('parameter')}</code>
            </div>
"""
                if vuln.get('payload'):
                    html += f"""
            <div class="vuln-detail">
                <span class="vuln-label">Payload:</span> <code>{self._escape_html(vuln.get('payload', ''))}</code>
            </div>
"""
                html += f"""
            <div class="vuln-detail">
                <span class="vuln-label">Descrição:</span> {vuln.get('description', 'N/A')}
            </div>
            <div class="vuln-detail">
                <span class="vuln-label">CWE:</span> {vuln.get('cwe', 'N/A')}
            </div>
"""
                try:
                    mit_html = get_mitigation_html(vuln)
                except Exception:
                    mit_html = f"<div>{vuln.get('mitigation','N/A')}</div>"

                html += f"""
            <div class="vuln-detail">
                <span class="vuln-label">Mitigação:</span> {mit_html}
            </div>
        </div>
"""
        
        html += """
        <h2>💡 Recomendações</h2>
        <div class="recommendations">
            <h3>Ações Prioritárias</h3>
            <ul>
                <li>Corrija imediatamente todas as vulnerabilidades CRITICAL e HIGH</li>
                <li>Implemente validação e sanitização de entrada em todos os pontos de entrada de dados</li>
                <li>Use prepared statements para prevenir SQL Injection</li>
                <li>Configure adequadamente os security headers (HSTS, CSP, X-Frame-Options, etc.)</li>
                <li>Implemente proteção CSRF em todos os formulários POST</li>
                <li>Force o uso de HTTPS com certificado SSL/TLS válido</li>
                <li>Remova informações sensíveis expostas (headers, comentários, arquivos de configuração)</li>
                <li>Realize testes de segurança regularmente</li>
            </ul>
        </div>
        
        <div style="margin-top: 40px; padding-top: 20px; border-top: 2px solid #ddd; text-align: center; color: #7f8c8d;">
            <p>Relatório gerado automaticamente pela Ferramenta de Avaliação de Segurança de Aplicações Web</p>
            <p>Data: """ + datetime.now().strftime("%d/%m/%Y %H:%M:%S") + """</p>
        </div>
    </div>
</body>
</html>
"""
        
        return html
    
    def _get_risk_class(self, score: float) -> str:
        """Retorna a classe CSS baseada no risk score"""
        if score < 30:
            return "risk-low"
        elif score < 70:
            return "risk-medium"
        else:
            return "risk-high"
    
    def _calculate_percentage(self, value: int, total: int) -> str:
        """Calcula percentual"""
        if total == 0:
            return "0.0"
        return f"{(value / total * 100):.1f}"
    
    def _escape_html(self, text: str) -> str:
        """Escapa HTML para exibição segura"""
        return (text
                .replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;')
                .replace('"', '&quot;')
                .replace("'", '&#39;'))


def generate_reports(scan_results: Dict[str, Any], scan_id: str = None) -> Dict[str, str]:
    """Função auxiliar para gerar relatórios"""
    generator = ReportGenerator(scan_results)
    return generator.generate_all_formats(scan_id)


if __name__ == "__main__":
    # Teste standalone
    sample_results = {
        "status": "success",
        "target": "https://example.com",
        "scan_id": "scan_test_123",
        "start_time": datetime.now().isoformat(),
        "end_time": datetime.now().isoformat(),
        "duration_seconds": 45.2,
        "urls_scanned": 10,
        "vulnerabilities": [
            {
                "type": "SQL Injection",
                "severity": "critical",
                "url": "https://example.com/login",
                "parameter": "username",
                "payload": "' OR '1'='1",
                "description": "Possível SQL Injection detectada",
                "evidence": "Erro SQL na resposta",
                "mitigation": "Use prepared statements",
                "cwe": "CWE-89",
                "timestamp": datetime.now().isoformat()
            }
        ],
        "statistics": {
            "total": 1,
            "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
            "by_type": {"SQL Injection": 1},
            "risk_score": 85.5
        }
    }
    
    reports = generate_reports(sample_results)
    print("Relatórios gerados:")
    for format_type, filepath in reports.items():
        print(f"- {format_type.upper()}: {filepath}")
