"""
Módulo de Mitigações - Baseado em OWASP Top 10 2021, NIST SP 800-53, CWE/SANS Top 25
Define recomendações detalhadas e acionáveis por tipo de vulnerabilidade e severidade.
Fornece helpers para formatar mitigações como texto simples ou HTML para inclusão em relatórios.

Referências principais:
- OWASP Top 10 2021: https://owasp.org/www-project-top-ten/
- CWE Top 25: https://cwe.mitre.org/top25/
- NIST Cybersecurity Framework: https://www.nist.gov/cyberframework
- SANS Top 25: https://www.sans.org/top25-software-errors/
"""
from typing import Dict, Any, List


MITIGATIONS: Dict[str, Dict[str, Dict[str, Any]]] = {
    # Tipo -> severidade -> {summary, steps, references, cwe, cvss}
    "SQL Injection": {
        "critical": {
            "summary": "Use prepared statements/parameterized queries e implemente defesa em profundidade contra SQLi.",
            "steps": [
                "IMEDIATO: Substitua concatenação de strings por prepared statements (PDO/MySQLi PHP, parameterized queries Python/Java).",
                "Implemente validação de entrada com whitelist rigorosa - nunca confie em input do usuário.",
                "Use ORMs seguros que abstraem SQL (SQLAlchemy, Hibernate, Entity Framework) com configuração segura.",
                "Aplique princípio do menor privilégio: contas DB devem ter apenas permissões necessárias (read-only quando possível).",
                "Implemente WAF (ModSecurity, AWS WAF, Cloudflare) com regras OWASP Core Rule Set anti-SQLi.",
                "Desabilite mensagens de erro detalhadas em produção - retorne erros genéricos, logue detalhes internamente.",
                "Use stored procedures com validação adequada (mas não como única defesa).",
                "Implemente testes de segurança automatizados: SAST (Semgrep, SonarQube), DAST (OWASP ZAP, Burp Suite).",
                "Configure monitoramento de queries anômalas e rate limiting por usuário.",
                "Realize code reviews focados em construção dinâmica de queries e validação de input."
            ],
            "references": [
                "OWASP SQL Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                "CWE-89 SQL Injection: https://cwe.mitre.org/data/definitions/89.html",
                "NIST SP 800-53 SI-10 Information Input Validation: https://nvd.nist.gov/800-53/Rev4/control/SI-10",
                "PortSwigger SQL Injection: https://portswigger.net/web-security/sql-injection",
                "CAPEC-66 SQL Injection: https://capec.mitre.org/data/definitions/66.html"
            ],
            "cwe": "CWE-89",
            "owasp": "A03:2021 - Injection"
        }
    },
    "Cross-Site Scripting (XSS)": {
        "high": {
            "summary": "Implemente sanitização contextual de output e Content Security Policy restritiva.",
            "steps": [
                "IMEDIATO: Aplique encoding contextual apropriado para TODOS os pontos de saída (HTML, JavaScript, CSS, URL contexts).",
                "Use bibliotecas de sanitização testadas e mantidas: DOMPurify (JavaScript), Bleach (Python), OWASP Java Encoder.",
                "Implemente Content Security Policy (CSP) Level 3 com nonce/hash para scripts inline: script-src 'nonce-{random}' 'strict-dynamic'",
                "Configure cookies com flags de segurança: HttpOnly, Secure, SameSite=Strict para sessões críticas.",
                "Use frameworks modernos com auto-escape por padrão (React, Vue 3, Angular) e evite métodos inseguros (innerHTML, dangerouslySetInnerHTML).",
                "Implemente validação de entrada no servidor (defense in depth) mas NUNCA como única proteção.",
                "Use Trusted Types API para prevenir DOM-based XSS em browsers modernos.",
                "Configure X-XSS-Protection: 0 (desabilitar proteção obsoleta que pode ser bypassada).",
                "Implemente Subresource Integrity (SRI) para scripts/CSS de CDNs externos.",
                "Realize testes com ferramentas especializadas: XSS Hunter, Burp Suite Scanner, Google XSS Game para treinamento."
            ],
            "references": [
                "OWASP XSS Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                "CWE-79 Cross-site Scripting: https://cwe.mitre.org/data/definitions/79.html",
                "OWASP DOM Based XSS: https://owasp.org/www-community/attacks/DOM_Based_XSS",
                "Content Security Policy Reference: https://content-security-policy.com/",
                "Google CSP Evaluator: https://csp-evaluator.withgoogle.com/"
            ],
            "cwe": "CWE-79",
            "owasp": "A03:2021 - Injection"
        },
        "medium": {
            "summary": "Implemente encoding contextual e validação de entrada para prevenir XSS.",
            "steps": [
                "Escape todos dados de usuário ao renderizar HTML usando funções do framework.",
                "Valide entrada no formato esperado antes de processar (email, URL, números).",
                "Configure Content Security Policy básica para restringir fontes de scripts.",
                "Use atributos seguros em cookies (HttpOnly, Secure, SameSite).",
                "Revise código manualmente para pontos de injeção de conteúdo.",
                "Evite usar eval(), Function(), setTimeout/setInterval com strings."
            ],
            "references": [
                "OWASP XSS Prevention: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                "CWE-79: https://cwe.mitre.org/data/definitions/79.html"
            ],
            "cwe": "CWE-79",
            "owasp": "A03:2021 - Injection"
        }
    },
    "Cross-Site Request Forgery (CSRF)": {
        "medium": {
            "summary": "Implemente tokens anti-CSRF sincronizados e defesa em profundidade.",
            "steps": [
                "IMEDIATO: Gere tokens CSRF criptograficamente seguros (32+ bytes random) por sessão e valide em TODAS requisições state-changing.",
                "Implemente Synchronizer Token Pattern: token em formulário HTML + validação server-side obrigatória.",
                "Configure SameSite cookie attribute: SameSite=Lax para cookies gerais, SameSite=Strict para operações críticas.",
                "Valide Origin e Referer headers como defesa adicional (mas não única - podem ser omitidos).",
                "Implemente Double Submit Cookie pattern como alternativa: cookie + campo form devem coincidir.",
                "Requeira reautenticação para operações críticas (transferências, alteração senha, deleção de conta).",
                "Use custom headers (X-Requested-With: XMLHttpRequest) para requests AJAX verificadas server-side.",
                "Implemente CAPTCHA ou challenge-response para operações sensíveis de alto valor.",
                "Configure timeouts curtos para tokens CSRF (15-30 minutos) e regenere após ações críticas.",
                "Nunca use GET para operações que alteram estado - sempre POST/PUT/DELETE com validação CSRF."
            ],
            "references": [
                "OWASP CSRF Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
                "CWE-352 CSRF: https://cwe.mitre.org/data/definitions/352.html",
                "SameSite Cookie Spec: https://tools.ietf.org/html/draft-ietf-httpbis-cookie-same-site",
                "OWASP CSRF: https://owasp.org/www-community/attacks/csrf"
            ],
            "cwe": "CWE-352",
            "owasp": "A01:2021 - Broken Access Control"
        }
    },
    "Directory Traversal": {
        "high": {
            "summary": "Normalize caminhos, use whitelist e implemente validação rigorosa de filesystem access.",
            "steps": [
                "IMEDIATO: Implemente path canonicalization e valide que path resolvido está dentro do diretório permitido.",
                "Use whitelist de arquivos/diretórios acessíveis - NUNCA confie em input do usuário para construir paths.",
                "Remova/normalize sequências perigosas ANTES de usar: ../, ..\\ e todas variações encoded (%2e%2e%2f, ..%c0%af).",
                "Use APIs seguras de path do framework/linguagem: pathlib.Path().resolve() (Python), Path.normalize() (Node.js).",
                "Implemente chroot jail ou containerização para isolar filesystem da aplicação.",
                "Configure permissões restritivas no filesystem: aplicação deve rodar com usuário de baixo privilégio.",
                "Use IDs abstratos ao invés de nomes de arquivo diretos na interface do usuário.",
                "Valide extensões de arquivo com whitelist e use MIME type detection (não confie apenas em extensão).",
                "Implemente logging detalhado de tentativas de acesso a arquivos para detectar ataques.",
                "Realize testes com fuzzing de path traversal: dotdotpwn, OWASP ZAP."
            ],
            "references": [
                "OWASP Path Traversal: https://owasp.org/www-community/attacks/Path_Traversal",
                "CWE-22 Path Traversal: https://cwe.mitre.org/data/definitions/22.html",
                "CAPEC-126 Path Traversal: https://capec.mitre.org/data/definitions/126.html",
                "PortSwigger Directory Traversal: https://portswigger.net/web-security/file-path-traversal"
            ],
            "cwe": "CWE-22",
            "owasp": "A01:2021 - Broken Access Control"
        }
    },
    "Command Injection": {
        "critical": {
            "summary": "Elimine chamadas shell com input não confiável - use APIs nativas e validação extrema.",
            "steps": [
                "IMEDIATO: Remova execução de comandos shell que usam input do usuário - refatore para usar APIs nativas.",
                "Se shell for ABSOLUTAMENTE necessário: use whitelist estrita de comandos permitidos (enum/lista fixa).",
                "Passe argumentos como array/lista separada (subprocess.run([cmd, arg1, arg2])) - NUNCA concatene strings.",
                "Implemente validação extrema com regex: apenas caracteres alphanumericos e símbolos específicos permitidos.",
                "Use escape de shell apropriado da linguagem: shlex.quote() (Python), shellescape (PHP) - mas prefira evitar shell.",
                "Execute com usuário de privilégio mínimo e use containerização/sandboxing (Docker, Firejail, seccomp).",
                "Implemente timeout para comandos e monitore processos anômalos/inesperados.",
                "Configure AppArmor/SELinux profiles restritivos para a aplicação.",
                "Use static analysis tools (Semgrep, Bandit) para detectar exec/eval/system calls inseguros.",
                "Considere alternativas: bibliotecas nativas ao invés de wrappers de comandos CLI."
            ],
            "references": [
                "OWASP Command Injection: https://owasp.org/www-community/attacks/Command_Injection",
                "OWASP Command Injection Defense: https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
                "CWE-78 OS Command Injection: https://cwe.mitre.org/data/definitions/78.html",
                "CAPEC-88 Command Injection: https://capec.mitre.org/data/definitions/88.html"
            ],
            "cwe": "CWE-78",
            "owasp": "A03:2021 - Injection"
        }
    },
    "Missing Security Headers": {
        "medium": {
            "summary": "Configure headers HTTP de segurança modernos baseados em OWASP Secure Headers Project.",
            "steps": [
                "HSTS (HTTP Strict Transport Security): Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                "CSP (Content Security Policy): construa política restritiva adaptada à aplicação - evite 'unsafe-inline' e 'unsafe-eval'.",
                "X-Frame-Options: DENY (ou SAMEORIGIN se iframes legítimos) para prevenir clickjacking.",
                "X-Content-Type-Options: nosniff para prevenir MIME type sniffing.",
                "Referrer-Policy: strict-origin-when-cross-origin ou no-referrer para controlar vazamento de informações.",
                "Permissions-Policy: restrinja recursos sensíveis (camera, microphone, geolocation, payment).",
                "Cross-Origin-* headers: configure CORS apropriadamente - nunca use * em produção com credentials.",
                "Cache-Control: no-store para páginas com dados sensíveis.",
                "Configure no servidor web (Nginx, Apache, IIS) ou middleware da aplicação.",
                "Use ferramentas de validação: securityheaders.com, Mozilla Observatory."
            ],
            "references": [
                "OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/",
                "Security Headers Test: https://securityheaders.com/",
                "Mozilla Observatory: https://observatory.mozilla.org/",
                "MDN HTTP Headers: https://developer.mozilla.org/docs/Web/HTTP/Headers",
                "OWASP Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
            ],
            "cwe": "CWE-693",
            "owasp": "A05:2021 - Security Misconfiguration"
        },
        "low": {
            "summary": "Adicione headers de segurança básicos para melhorar postura de defesa.",
            "steps": [
                "Configure X-Content-Type-Options: nosniff",
                "Configure X-Frame-Options: SAMEORIGIN",
                "Adicione Referrer-Policy apropriada",
                "Revise documentação do servidor web para configuração."
            ],
            "references": [
                "OWASP Secure Headers: https://owasp.org/www-project-secure-headers/"
            ],
            "cwe": "CWE-693",
            "owasp": "A05:2021 - Security Misconfiguration"
        }
    },
    "Insecure Transport": {
        "high": {
            "summary": "Implemente TLS 1.3/1.2 com configuração moderna e force HTTPS em toda aplicação.",
            "steps": [
                "IMEDIATO: Obtenha certificado TLS válido (Let's Encrypt gratuito ou CA corporativa) e configure HTTPS.",
                "Configure TLS 1.3 como prioridade, TLS 1.2 como fallback - desabilite TLS 1.0/1.1 e SSLv3 completamente.",
                "Use cipher suites modernas com forward secrecy: ECDHE-RSA-AES256-GCM-SHA384, ECDHE-RSA-AES128-GCM-SHA256.",
                "Desabilite cifras fracas/quebradas: RC4, DES, 3DES, MD5, export ciphers.",
                "Configure HSTS header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                "Implemente redirecionamento 301 permanente de HTTP para HTTPS em TODAS as rotas.",
                "Submeta domínio para HSTS Preload List: hstspreload.org (após teste completo).",
                "Valide mixed content no frontend - todos recursos devem ser HTTPS.",
                "Configure OCSP Stapling para validação eficiente de certificados.",
                "Teste configuração com: SSL Labs (ssllabs.com/ssltest), testssl.sh, Mozilla SSL Config Generator."
            ],
            "references": [
                "SSL Labs Test: https://www.ssllabs.com/ssltest/",
                "Mozilla SSL Configuration: https://ssl-config.mozilla.org/",
                "OWASP Transport Layer Security: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                "CWE-319 Cleartext Transmission: https://cwe.mitre.org/data/definitions/319.html",
                "NIST SP 800-52: https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final"
            ],
            "cwe": "CWE-319",
            "owasp": "A02:2021 - Cryptographic Failures"
        }
    },
    "Sensitive File Exposure": {
        "high": {
            "summary": "Remova/proteja arquivos sensíveis e implemente controle de acesso rigoroso.",
            "steps": [
                "IMEDIATO: Remova arquivos de configuração, backups e dados sensíveis do diretório web público.",
                "Configure regras no servidor web para negar acesso a arquivos sensíveis (.env, .git/, config.*, backup.*, *.bak, .DS_Store).",
                "Mova todos arquivos de configuração para fora do webroot (diretório não acessível via HTTP).",
                "Use variáveis de ambiente ou secret management systems (AWS Secrets Manager, Azure Key Vault, HashiCorp Vault).",
                "Implemente .gitignore rigoroso para prevenir commit de arquivos sensíveis (.env, credentials, keys).",
                "Configure permissões de filesystem restritivas: 600 para arquivos sensíveis, 700 para diretórios.",
                "Implemente git hooks pre-commit para detectar secrets com ferramentas: git-secrets, detect-secrets, gitleaks.",
                "Use scanners de repositório: GitHub Secret Scanning, GitGuardian, TruffleHog.",
                "Implemente testes automatizados para detectar exposição de arquivos em CI/CD.",
                "Realize auditoria regular de estrutura de diretórios e arquivos expostos publicamente."
            ],
            "references": [
                "OWASP Sensitive Data Exposure: https://owasp.org/www-community/vulnerabilities/Exposure_of_Sensitive_Information_to_An_Unauthorized_Actor",
                "CWE-538 File/Directory Information Exposure: https://cwe.mitre.org/data/definitions/538.html",
                "PortSwigger Backup Files: https://portswigger.net/kb/issues/00600100_backup-file-disclosed",
                "GitHub Secret Scanning: https://docs.github.com/en/code-security/secret-scanning"
            ],
            "cwe": "CWE-538",
            "owasp": "A01:2021 - Broken Access Control"
        },
        "medium": {
            "summary": "Proteja arquivos de configuração e minimize exposição de informações.",
            "steps": [
                "Configure servidor web para bloquear acesso a arquivos sensíveis.",
                "Remova ou restrinja acesso a diretórios .git, backups, logs.",
                "Use variáveis de ambiente para informações sensíveis.",
                "Audite regularmente estrutura de diretórios públicos.",
                "Implemente .gitignore apropriado."
            ],
            "references": [
                "OWASP Sensitive Data Exposure: https://owasp.org/www-community/vulnerabilities/Exposure_of_Sensitive_Information_to_An_Unauthorized_Actor"
            ],
            "cwe": "CWE-538",
            "owasp": "A01:2021 - Broken Access Control"
        }
    },
    "Information Disclosure": {
        "medium": {
            "summary": "Minimize exposição de informações técnicas que facilitam reconnaissance de atacantes.",
            "steps": [
                "Remova ou customize banners/headers que revelam versões: Server, X-Powered-By, X-AspNet-Version.",
                "Configure páginas de erro genéricas em produção sem stack traces ou detalhes internos.",
                "Desabilite listagem de diretórios (autoindex) no servidor web.",
                "Remova comentários de código, debug info e informações de desenvolvimento do código produção.",
                "Configure logs para não expor informações sensíveis (passwords, tokens, PII).",
                "Use páginas 404/500 customizadas sem detalhes de paths internos ou tecnologias.",
                "Implemente rate limiting em endpoints de erro para prevenir information gathering.",
                "Remova metadata de arquivos (EXIF de imagens, propriedades de documentos).",
                "Configure robots.txt apropriadamente sem revelar estrutura de diretórios sensíveis.",
                "Use ferramentas de análise: Wappalyzer, BuiltWith para verificar vazamento de informações."
            ],
            "references": [
                "OWASP Information Exposure: https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url",
                "CWE-200 Information Exposure: https://cwe.mitre.org/data/definitions/200.html",
                "CWE-209 Error Information Leak: https://cwe.mitre.org/data/definitions/209.html",
                "CAPEC-169 Footprinting: https://capec.mitre.org/data/definitions/169.html"
            ],
            "cwe": "CWE-200",
            "owasp": "A05:2021 - Security Misconfiguration"
        },
        "low": {
            "summary": "Reduza exposição de informações técnicas da aplicação.",
            "steps": [
                "Customize mensagens de erro para não revelar detalhes internos.",
                "Remova headers que identificam tecnologias específicas.",
                "Desabilite páginas de debug em produção.",
                "Remova comentários de código do frontend.",
                "Configure error handling genérico."
            ],
            "references": [
                "OWASP Information Exposure: https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url",
                "CWE-200: https://cwe.mitre.org/data/definitions/200.html"
            ],
            "cwe": "CWE-200",
            "owasp": "A05:2021 - Security Misconfiguration"
        }
    }
}


def _format_text(m: Dict[str, Any]) -> str:
    """Formata mitigação como texto simples com todos os detalhes."""
    parts: List[str] = []
    parts.append("SUMÁRIO:")
    parts.append(m.get('summary', 'N/A'))
    parts.append('')
    
    # Adiciona classificações de segurança
    if 'cwe' in m:
        parts.append(f"CWE: {m['cwe']}")
    if 'owasp' in m:
        parts.append(f"OWASP Top 10: {m['owasp']}")
    parts.append('')
    
    steps = m.get('steps', [])
    if steps:
        parts.append('PASSOS DETALHADOS:')
        for i, s in enumerate(steps, 1):
            parts.append(f"{i}. {s}")
        parts.append('')
    
    refs = m.get('references', [])
    if refs:
        parts.append('REFERÊNCIAS OFICIAIS:')
        for r in refs:
            parts.append(f"• {r}")
    
    return '\n'.join(parts)


def _format_html(m: Dict[str, Any]) -> str:
    """Formata mitigação como HTML com estilização apropriada e legível."""
    html = '<div class="mitigation-details" style="padding: 20px; background: #f8f9fa; border-radius: 8px; margin-top: 10px;">'
    
    # Sumário com destaque
    html += f'<div class="mitigation-summary" style="margin-bottom: 15px; padding: 12px; background: white; border-left: 4px solid #0d6efd; border-radius: 4px;">'
    html += f'<strong style="color: #0d6efd; font-size: 14px;">📋 SUMÁRIO:</strong><br>'
    html += f'<span style="color: #495057; line-height: 1.6;">{m.get("summary","N/A")}</span>'
    html += '</div>'
    
    # Badges de classificação com espaçamento
    if 'cwe' in m or 'owasp' in m:
        html += '<div class="mitigation-classifications" style="margin-bottom: 15px;">'
        if 'cwe' in m:
            html += f'<span class="badge bg-info" style="margin-right: 8px; padding: 6px 12px; font-size: 12px;">{m["cwe"]}</span>'
        if 'owasp' in m:
            html += f'<span class="badge bg-warning text-dark" style="padding: 6px 12px; font-size: 12px;">{m["owasp"]}</span>'
        html += '</div>'
    
    # Passos detalhados com formatação melhorada
    steps = m.get('steps', [])
    if steps:
        html += '<div class="mitigation-steps" style="margin-bottom: 15px; padding: 12px; background: white; border-radius: 4px;">'
        html += '<strong style="color: #198754; font-size: 14px;">✅ PASSOS DETALHADOS:</strong>'
        html += '<ol style="margin-top: 10px; padding-left: 20px; line-height: 1.8;">'
        for s in steps:
            html += f'<li style="margin-bottom: 8px; color: #495057;">{s}</li>'
        html += '</ol></div>'
    
    # Referências com ícones e links melhor formatados
    refs = m.get('references', [])
    if refs:
        html += '<div class="mitigation-references" style="padding: 12px; background: white; border-radius: 4px;">'
        html += '<strong style="color: #6c757d; font-size: 14px;">🔗 REFERÊNCIAS OFICIAIS:</strong>'
        html += '<ul style="margin-top: 10px; padding-left: 20px; line-height: 1.8; list-style: none;">'
        for r in refs:
            # Extrai nome mais descritivo da URL
            if 'owasp.org' in r:
                icon = '🛡️'
                if 'cheatsheets' in r:
                    ref_name = 'OWASP Cheat Sheet'
                elif 'www-project' in r:
                    ref_name = 'OWASP Project'
                elif 'www-community' in r:
                    ref_name = 'OWASP Community'
                else:
                    ref_name = 'OWASP'
            elif 'cwe.mitre.org' in r:
                icon = '📊'
                ref_name = 'CWE - MITRE'
            elif 'nist.gov' in r or 'nvd.nist.gov' in r:
                icon = '🏛️'
                ref_name = 'NIST'
            elif 'portswigger.net' in r:
                icon = '🔬'
                ref_name = 'PortSwigger Academy'
            elif 'capec.mitre.org' in r:
                icon = '⚔️'
                ref_name = 'CAPEC - Attack Patterns'
            elif 'mozilla.org' in r:
                icon = '🦊'
                ref_name = 'Mozilla Developer Network'
            elif 'ssllabs.com' in r:
                icon = '🔐'
                ref_name = 'SSL Labs'
            elif 'github.com' in r:
                icon = '💻'
                ref_name = 'GitHub'
            else:
                icon = '🌐'
                ref_name = r.split('//')[-1].split('/')[0] if '//' in r else r
            
            html += f'<li style="margin-bottom: 6px;">{icon} <a href="{r}" target="_blank" rel="noopener" style="color: #0d6efd; text-decoration: none;">{ref_name}</a></li>'
        html += '</ul></div>'
    
    html += '</div>'
    return html


def get_mitigation_text(vuln: Dict[str, Any]) -> str:
    """Retorna mitigações em texto simples para a vulnerabilidade dada.

    Procura primeiro por uma entrada direta no MITIGATIONS por tipo e severidade.
    """
    vtype = vuln.get('type')
    sev = vuln.get('severity')
    if not vtype:
        return vuln.get('mitigation', 'N/A') or 'N/A'

    mapping = MITIGATIONS.get(vtype, {})
    # tenta severidade exata, depois fallback para any
    m = mapping.get(sev) or mapping.get('any')
    if m:
        base = _format_text(m)
        # combine com mitigation existente se houver
        existing = vuln.get('mitigation')
        if existing and existing.strip():
            return existing.strip() + "\n\n" + base
        return base

    return vuln.get('mitigation', 'N/A') or 'N/A'


def get_mitigation_html(vuln: Dict[str, Any]) -> str:
    """Retorna mitigações formatadas em HTML para inclusão no relatório HTML."""
    vtype = vuln.get('type')
    sev = vuln.get('severity')
    if not vtype:
        return f"<div>{vuln.get('mitigation','N/A')}</div>"

    mapping = MITIGATIONS.get(vtype, {})
    m = mapping.get(sev) or mapping.get('any')
    if m:
        base_html = _format_html(m)
        existing = vuln.get('mitigation')
        if existing and existing.strip():
            return f"<div><p>{existing.strip()}</p><hr>{base_html}</div>"
        return f"<div>{base_html}</div>"

    return f"<div>{vuln.get('mitigation','N/A')}</div>"
