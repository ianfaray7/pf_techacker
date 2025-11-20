# Web Security Scanner

Ferramenta automatizada de análise de segurança para aplicações web, desenvolvida para detectar vulnerabilidades do OWASP Top 10 e fornecer relatórios detalhados com recomendações de mitigação.

## Índice

1. [Descrição do Projeto](#descrição-do-projeto)
2. [Funcionalidades](#funcionalidades)
3. [Arquitetura do Sistema](#arquitetura-do-sistema)
4. [Estrutura do Projeto](#estrutura-do-projeto)
5. [Pré-requisitos](#pré-requisitos)
6. [Instalação e Execução](#instalação-e-execução)
7. [Uso da Ferramenta](#uso-da-ferramenta)
8. [Metodologia de Testes](#metodologia-de-testes)
9. [Resultados Obtidos](#resultados-obtidos)
10. [Sugestões de Mitigação](#sugestões-de-mitigação)
11. [CI/CD](#cicd-e-integração-contínua)
12. [Documentação](#documentação-adicional)

---

## Descrição do Projeto

O **Web Security Scanner** é uma ferramenta completa de avaliação de segurança desenvolvida para automatizar a detecção de vulnerabilidades em aplicações web. O sistema realiza varreduras profundas em URLs fornecidas, identificando falhas de segurança comuns e críticas.

### Objetivos

- Automatizar a detecção de vulnerabilidades em aplicações web
- Fornecer relatórios detalhados e acionáveis em múltiplos formatos
- Permitir monitoramento contínuo através de interface web interativa
- Facilitar a gestão de múltiplos projetos e scans simultâneos
- Priorizar vulnerabilidades por severidade e impacto

### Vulnerabilidades Detectadas

1. SQL Injection (SQLi)
2. Cross-Site Scripting (XSS)
3. Cross-Site Request Forgery (CSRF)
4. Directory Traversal
5. Command Injection
6. Information Disclosure
7. Missing Security Headers
8. Insecure Transport (HTTP)

---

## Funcionalidades

### Dashboard Interativo
- Interface web moderna com Bootstrap 5
- Gráficos em tempo real com Chart.js
- Sistema de filtros e busca
- Priorização por severidade

### Sistema de Autenticação
- Autenticação JWT
- Suporte multi-tenant
- Hash bcrypt
- Tokens com expiração

### Análise Heurística
- Detecção inteligente de padrões
- Cálculo de risk score (0-100)
- Classificação CWE e OWASP
- Priorização automática

### Relatórios Completos
- JSON, CSV, Markdown, HTML
- Evidências detalhadas
- Recomendações de mitigação
- Exemplos de código seguro

---

## Arquitetura do Sistema

```
┌─────────────────────────────────────────────────────────────┐
│                  CAMADA DE APRESENTAÇÃO                      │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐        │
│  │  Dashboard  │  │   Login     │  │  Relatórios │        │
│  └─────────────┘  └─────────────┘  └─────────────┘        │
└─────────────────────────────────────────────────────────────┘
                          │
                          │ REST API
                          ▼
┌─────────────────────────────────────────────────────────────┐
│                  CAMADA DE APLICAÇÃO                         │
│  │            FastAPI + JWT + Background Tasks           │  │
└─────────────────────────────────────────────────────────────┘
                          │
              ┌───────────┴───────────┐
              ▼                       ▼
┌───────────────────────────┐  ┌──────────────────┐
│   CAMADA DE NEGÓCIOS      │  │  CAMADA DE DADOS │
│  - Scanner Engine         │  │  - SQLite DB     │
│  - Report Generator       │  │  - File Storage  │
└───────────────────────────┘  └──────────────────┘
```

---

## Estrutura do Projeto

```
pf_techacker/
├── src/
│   ├── main.py
│   ├── scanner.py
│   ├── report_generator.py
│   ├── mitigations.py
│   ├── utils/
│   ├── templates/
│   └── static/
├── tests/
├── docs/
│   ├── TECHNICAL_REPORT.md
│   ├── ARCHITECTURE.md
│   ├── architecture_diagram.png
│   └── flowchart.pdf
├── .github/workflows/
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## Pré-requisitos

### Opção 1: Docker (Recomendado)
- Docker 20.10+
- Docker Compose 1.29+

### Opção 2: Local
- Python 3.11+
- pip

---

## Instalação e Execução

### Método 1: Docker

```bash
# Clonar repositório
git clone https://github.com/ianfaray7/pf_techacker.git
cd pf_techacker

# Executar
docker-compose up --build
```

Acesse: **http://localhost:8000**

Credenciais:
- Usuário: `admin`
- Senha: `admin123`

### Método 2: Local

```bash
# Clonar
git clone https://github.com/ianfaray7/pf_techacker.git
cd pf_techacker

# Criar ambiente virtual
python3 -m venv venv
source venv/bin/activate  # Linux/macOS
# venv\Scriptsctivate   # Windows

# Instalar dependências
pip install -r requirements.txt

# Executar
uvicorn src.main:app --host 0.0.0.0 --port 8000
```

---

## Uso da Ferramenta

### Via Interface Web

1. Acesse http://localhost:8000
2. Faça login
3. Clique em "Novo Scan"
4. Insira URL alvo
5. Configure profundidade (depth)
6. Inicie o scan
7. Visualize resultados e relatórios

### Via API

```bash
# Autenticar
curl -X POST "http://localhost:8000/token"   -H "Content-Type: application/x-www-form-urlencoded"   -d "username=admin&password=admin123"

# Iniciar scan
curl -X POST "http://localhost:8000/api/scan"   -H "Authorization: Bearer {token}"   -H "Content-Type: application/json"   -d '{"url": "http://testphp.vulnweb.com", "depth": 2}'
```

---

## Metodologia de Testes

### Processo

1. Validação de URL
2. Crawling e coleta de formulários
3. Injeção de payloads específicos
4. Análise de respostas
5. Classificação de severidade
6. Cálculo de risk score
7. Geração de relatórios

### Técnicas

**SQL Injection**: Payloads como `' OR '1'='1`, `admin' --`

**XSS**: Payloads como `<script>alert(1)</script>`

**CSRF**: Verificação de tokens em formulários

**Directory Traversal**: Payloads como `../../../etc/passwd`

**Security Headers**: Verificação de HSTS, CSP, X-Frame-Options

### Risk Score

```
Risk Score = (
    (Critical × 10) + 
    (High × 7) + 
    (Medium × 4) + 
    (Low × 2) + 
    (Info × 1)
) / Total × 10
```

Escala 0-100: Baixo (0-30), Médio (31-60), Alto (61-85), Crítico (86-100)

---

## Resultados Obtidos

### Exemplo de Vulnerabilidade

```json
{
  "type": "SQL Injection",
  "severity": "critical",
  "url": "https://example.com/login.php",
  "parameter": "username",
  "payload": "' OR '1'='1",
  "evidence": "Erro SQL: mysql_fetch_array()",
  "mitigation": "Use prepared statements",
  "cwe": "CWE-89",
  "owasp": "A03:2021 - Injection"
}
```

### Estatísticas

```json
{
  "total_vulnerabilities": 15,
  "by_severity": {
    "critical": 2,
    "high": 5,
    "medium": 6,
    "low": 2
  },
  "risk_score": 68.5,
  "urls_scanned": 47,
  "duration_seconds": 145
}
```

---

## Sugestões de Mitigação

### SQL Injection

**Problema**: Concatenação direta de entrada

**Solução**:
```php
// Vulnerável
$query = "SELECT * FROM users WHERE username = '" . $_POST['username'] . "'";

// Seguro
$stmt = $pdo->prepare("SELECT * FROM users WHERE username = :username");
$stmt->execute(['username' => $_POST['username']]);
```

### XSS

**Problema**: Output não sanitizado

**Solução**:
```php
// Vulnerável
echo "<div>" . $_GET['name'] . "</div>";

// Seguro
echo "<div>" . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8') . "</div>";
```

### CSRF

**Solução**:
```html
<form method="POST">
    <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
    <!-- campos do formulário -->
</form>
```

### Security Headers

**Nginx**:
```nginx
add_header Strict-Transport-Security "max-age=31536000" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Content-Security-Policy "default-src 'self'" always;
```

---

## CI/CD e Integração Contínua

### Pipeline GitHub Actions

Localização: `.github/workflows/security_scan.yml`

Etapas:
1. Checkout do código
2. Setup Python 3.11
3. Instalação de dependências
4. Análise com Bandit
5. Testes com Pytest
6. Verificação de formatação (Black)
7. Build Docker

### Executar Localmente

```bash
# Análise de segurança
bandit -r src/ -f json -o security_report.json

# Testes
pytest tests/ -v --cov=src --cov-report=html

# Formatação
black src/ tests/ --check

# Build Docker
docker build -t web-scanner:test .
```

---

## Documentação Adicional


### Vídeo Demonstrativo

https://youtu.be/fo9QKt4Nbu0


## Referências

1. OWASP Top 10 - https://owasp.org/www-project-top-ten/
2. OWASP Testing Guide - https://owasp.org/www-project-web-security-testing-guide/
3. CWE/SANS Top 25 - https://cwe.mitre.org/top25/
4. FastAPI Documentation - https://fastapi.tiangolo.com/
5. NIST Cybersecurity Framework - https://www.nist.gov/cyberframework

---

**Web Security Scanner** - Ferramenta de Análise de Segurança para Aplicações Web
