"""
Biblioteca de Mitigações Detalhadas para Vulnerabilidades
Fornece recomendações profissionais e específicas de cybersecurity
"""

MITIGATION_LIBRARY = {
    "SQL Injection": {
        "severity": "CRITICAL",
        "priority": "URGENTE - MÁXIMA PRIORIDADE",
        "description": "SQL Injection permite que atacantes executem queries SQL arbitrárias no banco de dados, podendo resultar em vazamento de dados, modificação ou destruição de informações.",
        "immediate_actions": [
            "Identificar e corrigir TODAS as queries dinâmicas na aplicação",
            "Revisar logs para identificar tentativas de exploração",
            "Considerar isolar o banco de dados temporariamente se houver indicação de exploração ativa"
        ],
        "technical_solutions": [
            {
                "name": "Prepared Statements (Solução Primária)",
                "description": "Use prepared statements/parameterized queries em TODAS as queries",
                "example_python": """# ERRADO (vulnerável):
query = f"SELECT * FROM users WHERE id = {user_id}"
cursor.execute(query)

# CORRETO (seguro):
query = "SELECT * FROM users WHERE id = ?"
cursor.execute(query, (user_id,))

# Com SQLAlchemy ORM:
user = session.query(User).filter(User.id == user_id).first()""",
                "example_php": """// ERRADO (vulnerável):
$query = "SELECT * FROM users WHERE id = " . $_GET['id'];

// CORRETO (seguro - PDO):
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$_GET['id']]);

// CORRETO (seguro - MySQLi):
$stmt = $mysqli->prepare("SELECT * FROM users WHERE id = ?");
$stmt->bind_param("i", $_GET['id']);
$stmt->execute();"""
            },
            {
                "name": "Input Validation",
                "description": "Implemente validação rigorosa de entrada usando whitelist",
                "implementation": """- Use expressões regulares estritas
- Valide tipo de dados (int, string, email, etc)
- Rejeite caracteres especiais SQL: ' " ; -- /* */ xp_ sp_
- Limite tamanho dos inputs
- Use type casting apropriado"""
            },
            {
                "name": "Least Privilege",
                "description": "Aplique princípio do menor privilégio nas contas de banco de dados",
                "implementation": """- Aplicação deve usar conta com permissões mínimas
- Remova permissões de DROP, ALTER, CREATE se não necessário
- Use contas diferentes para diferentes funções
- Nunca use 'root' ou 'sa' em produção
- Implemente database firewall rules"""
            },
            {
                "name": "WAF (Web Application Firewall)",
                "description": "Configure WAF com regras anti-SQLi",
                "tools": ["ModSecurity", "Cloudflare WAF", "AWS WAF", "Azure WAF"]
            },
            {
                "name": "Error Handling",
                "description": "Desabilite mensagens de erro detalhadas em produção",
                "implementation": """- Retorne mensagens genéricas ao usuário
- Log detalhes completos apenas server-side
- Configure display_errors=Off (PHP)
- Use custom error pages"""
            }
        ],
        "code_review_checklist": [
            "Todas as queries usam prepared statements?",
            "Nenhuma concatenação de strings em SQL?",
            "Input validation implementada?",
            "Stored procedures usam parâmetros?",
            "ORM configurado corretamente?"
        ],
        "testing": [
            "Teste com payloads comuns: ' OR '1'='1 -- ",
            "Teste injeção em diferentes pontos (GET, POST, Headers, Cookies)",
            "Use ferramentas: SQLMap, Burp Suite, OWASP ZAP",
            "Realize penetration testing regular"
        ],
        "references": [
            "OWASP SQL Injection Prevention Cheat Sheet",
            "CWE-89: Improper Neutralization of Special Elements used in an SQL Command",
            "SANS Top 25 Most Dangerous Software Errors #1",
            "OWASP Top 10 2021 - A03:Injection"
        ],
        "compliance": {
            "PCI-DSS": "Requirement 6.5.1 - Injection flaws",
            "GDPR": "Article 32 - Security of processing",
            "ISO27001": "A.14.2.5 - Secure system engineering principles"
        }
    },
    
    "Cross-Site Scripting (XSS)": {
        "severity": "HIGH",
        "priority": "ALTA PRIORIDADE",
        "description": "XSS permite injeção de código JavaScript malicioso que é executado no navegador das vítimas, podendo resultar em roubo de credenciais, session hijacking e desfiguração de páginas.",
        "immediate_actions": [
            "Identificar todos os pontos de exibição de conteúdo fornecido pelo usuário",
            "Implementar sanitização de saída imediatamente",
            "Revisar código de templates e views"
        ],
        "technical_solutions": [
            {
                "name": "Output Encoding (Solução Primária)",
                "description": "Encode TODOS os dados antes de exibir no HTML",
                "encoding_context": {
                    "HTML Context": "< > & \" ' / convertidos para &lt; &gt; &amp; &quot; &#x27; &#x2F;",
                    "JavaScript Context": "Escape Unicode \\xHH",
                    "CSS Context": "Escape hexadecimal \\HH",
                    "URL Context": "URL encoding %HH"
                },
                "example_python": """from html import escape

# ERRADO (vulnerável):
html = f"<div>{user_input}</div>"

# CORRETO (seguro):
html = f"<div>{escape(user_input)}</div>"

# Com Jinja2 (auto-escaping):
{{ user_input }}  # Escapa automaticamente

# Com DOMPurify (JavaScript):
element.innerHTML = DOMPurify.sanitize(userInput);"""
            },
            {
                "name": "Content Security Policy (CSP)",
                "description": "Configure CSP headers restritivos",
                "example_header": """Content-Security-Policy: 
    default-src 'self';
    script-src 'self' 'nonce-{random}';
    style-src 'self' 'unsafe-inline';
    img-src 'self' data: https:;
    font-src 'self';
    connect-src 'self';
    frame-ancestors 'none';
    base-uri 'self';
    form-action 'self'""",
                "implementation": """- Use nonces ou hashes para scripts inline
- Evite 'unsafe-inline' e 'unsafe-eval'
- Report violations via report-uri
- Test with report-only mode first"""
            },
            {
                "name": "HttpOnly & Secure Cookies",
                "description": "Proteja cookies de acesso via JavaScript",
                "example": """Set-Cookie: session=abc123; 
    HttpOnly;
    Secure;
    SameSite=Strict;
    Path=/;
    Max-Age=3600"""
            },
            {
                "name": "Sanitization Libraries",
                "description": "Use bibliotecas testadas",
                "libraries": {
                    "JavaScript": "DOMPurify, js-xss",
                    "Python": "Bleach, nh3",
                    "PHP": "HTML Purifier",
                    "Java": "OWASP Java Encoder",
                    ".NET": "Microsoft.Security.Application"
                }
            }
        ],
        "security_headers": [
            "X-XSS-Protection: 1; mode=block",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
            "Referrer-Policy: strict-origin-when-cross-origin"
        ],
        "code_review_checklist": [
            "Toda saída de dados é escapada?",
            "CSP configurado corretamente?",
            "Cookies têm HttpOnly flag?",
            "Templates usam auto-escaping?",
            "innerHTML usado com sanitização?"
        ],
        "testing": [
            "Teste payloads: <script>alert(1)</script>, <img src=x onerror=alert(1)>",
            "Teste em diferentes contextos: HTML, JavaScript, URL",
            "Use ferramentas: Burp Suite, XSStrike, XSSer",
            "Test encoding bypass techniques"
        ],
        "references": [
            "OWASP XSS Prevention Cheat Sheet",
            "CWE-79: Improper Neutralization of Input During Web Page Generation",
            "OWASP Top 10 2021 - A03:Injection",
            "PortSwigger Web Security Academy - XSS"
        ]
    },
    
    "Cross-Site Request Forgery (CSRF)": {
        "severity": "MEDIUM-HIGH",
        "priority": "ALTA PRIORIDADE",
        "description": "CSRF permite que atacantes executem ações não autorizadas em nome de usuários autenticados, como transferências bancárias, mudança de senha ou alteração de configurações.",
        "immediate_actions": [
            "Identificar TODOS os formulários e actions sensíveis",
            "Implementar tokens CSRF em todas as operações state-changing",
            "Revisar operações POST/PUT/DELETE sem proteção"
        ],
        "technical_solutions": [
            {
                "name": "Synchronizer Token Pattern (Primário)",
                "description": "Implemente tokens CSRF únicos por sessão",
                "example_python_flask": """from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
app.config['SECRET_KEY'] = 'strong-random-key-here'
csrf = CSRFProtect(app)

# Template:
<form method="POST">
    {{ csrf_token() }}
    <!-- form fields -->
</form>

# Validação automática via CSRFProtect""",
                "example_python_django": """# settings.py
MIDDLEWARE = [
    'django.middleware.csrf.CsrfViewMiddleware',
]

# Template:
<form method="POST">
    {% csrf_token %}
    <!-- form fields -->
</form>""",
                "example_nodejs": """const csrf = require('csurf');
const csrfProtection = csrf({ cookie: true });

app.post('/transfer', csrfProtection, (req, res) => {
    // Token validado automaticamente
    // Process request
});

// No template:
<input type="hidden" name="_csrf" value="{{ csrfToken }}">"""
            },
            {
                "name": "SameSite Cookie Attribute",
                "description": "Use SameSite attribute para prevenção adicional",
                "configuration": """Set-Cookie: sessionid=abc123; 
    SameSite=Strict;  # Ou 'Lax' para melhor usabilidade
    Secure; 
    HttpOnly;
    Path=/;
    Max-Age=3600""",
                "options": {
                    "Strict": "Melhor proteção, mas pode quebrar funcionalidades legítimas",
                    "Lax": "Boa proteção com melhor usabilidade (recomendado)",
                    "None": "Sem proteção (requer Secure flag)"
                }
            },
            {
                "name": "Double Submit Cookie Pattern",
                "description": "Alternativa quando sessão server-side não é viável",
                "implementation": """1. Gere token aleatório
2. Envie via cookie E hidden field
3. Valide que ambos são iguais no servidor
4. Não armazene em sessão server-side"""
            },
            {
                "name": "Origin/Referer Validation",
                "description": "Validação adicional (defesa em profundidade)",
                "example": """def validate_origin(request):
    origin = request.headers.get('Origin')
    referer = request.headers.get('Referer')
    
    allowed_origins = ['https://example.com']
    
    if origin and origin not in allowed_origins:
        return False
    
    return True"""
            }
        ],
        "best_practices": [
            "Reautentique operações sensíveis (confirmação de senha)",
            "Use CAPTCHA para ações críticas",
            "Implemente rate limiting",
            "Log todas as operações sensíveis",
            "Notifique usuários de ações importantes via email"
        ],
        "code_review_checklist": [
            "Todos os POSTs têm proteção CSRF?",
            "SameSite configurado em cookies?",
            "Token único por sessão?",
            "Validação server-side implementada?",
            "Operações GET são idempotentes?"
        ],
        "testing": [
            "Remova token e tente submeter form",
            "Use token de outra sessão",
            "Teste sem SameSite cookie",
            "Ferramentas: Burp Suite, OWASP ZAP"
        ],
        "references": [
            "OWASP CSRF Prevention Cheat Sheet",
            "CWE-352: Cross-Site Request Forgery",
            "OWASP Top 10 2021 - A01:Broken Access Control"
        ]
    },
    
    "Directory Traversal": {
        "severity": "HIGH",
        "priority": "ALTA PRIORIDADE",
        "description": "Path Traversal permite acesso não autorizado a arquivos e diretórios fora do diretório web root, podendo expor arquivos sensíveis do sistema como /etc/passwd, configurações, código-fonte.",
        "immediate_actions": [
            "Identificar todos os pontos de acesso a arquivos via input do usuário",
            "Implementar whitelist de arquivos permitidos",
            "Revisar permissões de filesystem"
        ],
        "technical_solutions": [
            {
                "name": "Path Canonicalization & Validation",
                "description": "Normalize e valide caminhos antes de usar",
                "example_python": """import os
from pathlib import Path

UPLOAD_DIR = "/var/www/uploads"

def get_safe_path(filename):
    # Remove nome de diretório, mantém apenas basename
    safe_name = os.path.basename(filename)
    
    # Constrói caminho absoluto
    full_path = Path(UPLOAD_DIR) / safe_name
    full_path = full_path.resolve()
    
    # Verifica se está dentro do diretório permitido
    if not str(full_path).startswith(UPLOAD_DIR):
        raise ValueError("Path traversal attempt detected")
    
    return full_path

# Uso:
try:
    safe_path = get_safe_path(user_filename)
    with open(safe_path, 'r') as f:
        content = f.read()
except ValueError:
    return "Access denied"
""",
                "example_php": """<?php
$base_dir = '/var/www/uploads/';
$filename = basename($_GET['file']); // Remove directory

$full_path = realpath($base_dir . $filename);

// Verify path is within allowed directory
if (strpos($full_path, $base_dir) !== 0) {
    die('Access denied');
}

readfile($full_path);
?>"""
            },
            {
                "name": "Whitelist Approach",
                "description": "Use whitelist de arquivos permitidos",
                "example": """ALLOWED_FILES = {
    'logo.png': '/var/www/images/logo.png',
    'report.pdf': '/var/www/docs/report.pdf',
    'style.css': '/var/www/css/style.css'
}

def serve_file(filename):
    if filename not in ALLOWED_FILES:
        return "File not found", 404
    
    return send_file(ALLOWED_FILES[filename])"""
            },
            {
                "name": "Chroot Jail",
                "description": "Isole aplicação em chroot environment (Unix)",
                "implementation": """# Configure chroot em systemd service
[Service]
RootDirectory=/var/www/app
ReadWritePaths=/var/www/app/uploads
ReadOnlyPaths=/var/www/app/static"""
            }
        ],
        "dangerous_patterns": [
            "../ (Unix path traversal)",
            "..\\  (Windows path traversal)",
            "%2e%2e%2f (URL encoded)",
            "%252e%252e%252f (Double URL encoded)",
            "..%c0%af (UTF-8 encoding bypass)",
            "..%ef%bc%8f (Unicode bypass)"
        ],
        "filesystem_security": [
            "Configure permissões restritivas (chmod 640)",
            "Use least privilege para processo da aplicação",
            "Disable directory listing",
            "Separe uploads de código executável",
            "Use noexec mount option para uploads"
        ],
        "code_review_checklist": [
            "Inputs de arquivo são validados?",
            "Path canonicalization implementada?",
            "Whitelist de arquivos existe?",
            "Permissões de filesystem corretas?",
            "Chroot/sandbox configurado?"
        ],
        "testing": [
            "Teste payloads: ../../../etc/passwd, ..\\..\\windows\\system.ini",
            "Teste encodings: %2e%2e%2f, ..%c0%af",
            "Teste null byte injection: ../../../etc/passwd%00.txt",
            "Ferramentas: dotdotpwn, Burp Suite"
        ],
        "references": [
            "OWASP Path Traversal",
            "CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
            "CAPEC-126: Path Traversal"
        ]
    },
    
    "Command Injection": {
        "severity": "CRITICAL",
        "priority": "URGENTE - MÁXIMA PRIORIDADE",
        "description": "OS Command Injection é uma das vulnerabilidades mais críticas, permitindo execução arbitrária de comandos do sistema operacional, resultando em comprometimento total do servidor.",
        "immediate_actions": [
            "URGENTE: Identificar e remover TODAS as chamadas de sistema com input do usuário",
            "Revisar logs para identificar exploração ativa",
            "Considerar isolar servidor se houver indicação de comprometimento",
            "Implementar soluções alternativas sem uso de shell commands"
        ],
        "technical_solutions": [
            {
                "name": "Evitar Chamadas de Sistema (PRIMÁRIO)",
                "description": "NUNCA use shell commands com input não confiável. Use APIs nativas.",
                "example_python": """# EXTREMAMENTE VULNERÁVEL:
import os
os.system(f"ping -c 1 {user_input}")

# AINDA VULNERÁVEL:
os.popen(f"nslookup {user_input}")

# CORRETO (use subprocess com lista de args):
import subprocess

result = subprocess.run(
    ['ping', '-c', '1', user_input],  # Lista de argumentos
    capture_output=True,
    timeout=5,
    check=False,
    shell=False  # NUNCA use shell=True com input de usuário
)

# MELHOR AINDA (use biblioteca nativa):
import socket
try:
    socket.gethostbyname(user_input)
except socket.error:
    print("Host não encontrado")
""",
                "example_php": """// EXTREMAMENTE VULNERÁVEL:
system("ping -c 1 " . $_GET['host']);

// AINDA VULNERÁVEL:
exec("nslookup " . escapeshellarg($_GET['host']));

// MELHOR (mas ainda não recomendado):
$host = escapeshellarg($_GET['host']);
$output = shell_exec("ping -c 1 " . $host);

// CORRETO (use funções nativas):
$ip = gethostbyname($_GET['host']);

// Se comando for absolutamente necessário:
if (preg_match('/^[a-zA-Z0-9.-]+$/', $_GET['host'])) {
    $host = escapeshellarg($_GET['host']);
    exec("ping -c 1 " . $host, $output, $return);
}
"""
            },
            {
                "name": "Whitelist de Comandos",
                "description": "Se comandos forem inevitáveis, use whitelist estrita",
                "example": """ALLOWED_COMMANDS = ['ping', 'nslookup', 'dig']

def safe_command(command, target):
    # Valida comando
    if command not in ALLOWED_COMMANDS:
        raise ValueError("Comando não permitido")
    
    # Valida target com regex estrito
    if not re.match(r'^[a-zA-Z0-9.-]+$', target):
        raise ValueError("Target contém caracteres inválidos")
    
    # Limita tamanho
    if len(target) > 255:
        raise ValueError("Target muito longo")
    
    # Executa com timeout
    result = subprocess.run(
        [command, '-c', '1', target],
        capture_output=True,
        timeout=5
    )
    
    return result.stdout.decode()
"""
            },
            {
                "name": "Sandboxing & Containerização",
                "description": "Isole execução de comandos",
                "docker_example": """# Dockerfile com restrições
FROM python:3.11-slim

# Rode como usuário não-privilegiado
RUN useradd -m -u 1000 appuser
USER appuser

# No código:
subprocess.run(
    ['docker', 'run', '--rm', '--network=none', 
     'alpine', 'ping', '-c', '1', validated_host],
    timeout=10
)""",
                "capabilities": """# Remova capabilities perigosas
docker run --cap-drop=ALL --cap-add=NET_RAW myapp"""
            },
            {
                "name": "Disable Dangerous Functions",
                "description": "Desabilite funções perigosas no ambiente",
                "php_ini": """disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source""",
                "python": """# Use RestrictedPython ou políticas de segurança
# Configure AppArmor/SELinux profiles"""
            }
        ],
        "dangerous_characters": [
            "; (command separator)",
            "| (pipe)",
            "& (background execution)",
            "$ (variable expansion)",
            "` (command substitution)",
            "\\ (escape)",
            "! (history expansion)",
            "< > (redirection)",
            "( ) (subshell)",
            "{ } (brace expansion)",
            "* ? (wildcards)"
        ],
        "security_layers": [
            "Input validation (whitelist)",
            "Use subprocess com shell=False",
            "Least privilege execution",
            "Sandboxing/containerização",
            "AppArmor/SELinux profiles",
            "Disable dangerous functions",
            "Network isolation",
            "Resource limits (ulimit)"
        ],
        "code_review_checklist": [
            "Nenhuma chamada de sistema com input de usuário?",
            "subprocess usa shell=False?",
            "Whitelist de comandos implementada?",
            "Validação de input rigorosa?",
            "Sandbox/container configurado?",
            "Funções perigosas desabilitadas?",
            "Logs de execução implementados?"
        ],
        "testing": [
            "Teste payloads: ; ls, | cat /etc/passwd, `whoami`",
            "Teste encodings e bypass",
            "Ferramentas: Commix, Burp Suite",
            "Penetration testing regular"
        ],
        "monitoring": [
            "Log todas as execuções de comando",
            "Monitor processos filhos anômalos",
            "Alert em comandos suspeitos",
            "IDS/IPS rules para command injection",
            "File integrity monitoring"
        ],
        "references": [
            "OWASP Command Injection",
            "CWE-78: OS Command Injection",
            "CAPEC-88: OS Command Injection",
            "SANS Top 25 CWE"
        ]
    }
}


def get_mitigation(vulnerability_type: str) -> dict:
    """Retorna mitigação detalhada para um tipo de vulnerabilidade"""
    return MITIGATION_LIBRARY.get(vulnerability_type, {
        "severity": "UNKNOWN",
        "priority": "REVISAR",
        "description": "Mitigação detalhada não disponível. Consulte documentação OWASP.",
        "immediate_actions": ["Revisar código manualmente", "Consultar especialista em segurança"],
        "references": ["OWASP Top 10", "CWE/SANS Top 25"]
    })


def format_mitigation_for_report(vulnerability_type: str, format_type: str = "text") -> str:
    """Formata mitigação para inclusão em relatórios"""
    mitigation = get_mitigation(vulnerability_type)
    
    if format_type == "markdown":
        return _format_markdown(mitigation)
    elif format_type == "html":
        return _format_html(mitigation)
    else:
        return _format_text(mitigation)


def _format_text(mitigation: dict) -> str:
    """Formata mitigação como texto simples"""
    text = f"SEVERIDADE: {mitigation.get('severity', 'UNKNOWN')}\n"
    text += f"PRIORIDADE: {mitigation.get('priority', 'REVISAR')}\n\n"
    text += f"DESCRIÇÃO: {mitigation.get('description', 'N/A')}\n\n"
    
    if 'immediate_actions' in mitigation:
        text += "AÇÕES IMEDIATAS:\n"
        for action in mitigation['immediate_actions']:
            text += f"  • {action}\n"
        text += "\n"
    
    if 'references' in mitigation:
        text += "REFERÊNCIAS:\n"
        for ref in mitigation['references']:
            text += f"  - {ref}\n"
    
    return text


def _format_markdown(mitigation: dict) -> str:
    """Formata mitigação como Markdown"""
    md = f"## Severidade: {mitigation.get('severity', 'UNKNOWN')}\n"
    md += f"**Prioridade:** {mitigation.get('priority', 'REVISAR')}\n\n"
    md += f"{mitigation.get('description', 'N/A')}\n\n"
    
    if 'immediate_actions' in mitigation:
        md += "### Ações Imediatas\n\n"
        for action in mitigation['immediate_actions']:
            md += f"- {action}\n"
        md += "\n"
    
    if 'technical_solutions' in mitigation:
        md += "### Soluções Técnicas\n\n"
        for idx, solution in enumerate(mitigation['technical_solutions'], 1):
            md += f"#### {idx}. {solution.get('name', 'Solução')}\n\n"
            md += f"{solution.get('description', '')}\n\n"
    
    if 'references' in mitigation:
        md += "### Referências\n\n"
        for ref in mitigation['references']:
            md += f"- {ref}\n"
    
    return md


def _format_html(mitigation: dict) -> str:
    """Formata mitigação como HTML"""
    html = f"<div class='mitigation'>\n"
    html += f"<h3>Severidade: <span class='severity-{mitigation.get('severity', 'unknown').lower()}'>{mitigation.get('severity', 'UNKNOWN')}</span></h3>\n"
    html += f"<p><strong>Prioridade:</strong> {mitigation.get('priority', 'REVISAR')}</p>\n"
    html += f"<p>{mitigation.get('description', 'N/A')}</p>\n"
    
    if 'immediate_actions' in mitigation:
        html += "<h4>Ações Imediatas</h4>\n<ul>\n"
        for action in mitigation['immediate_actions']:
            html += f"<li>{action}</li>\n"
        html += "</ul>\n"
    
    if 'references' in mitigation:
        html += "<h4>Referências</h4>\n<ul>\n"
        for ref in mitigation['references']:
            html += f"<li>{ref}</li>\n"
        html += "</ul>\n"
    
    html += "</div>\n"
    return html
