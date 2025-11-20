"""
API Principal - FastAPI
Endpoints para scan de vulnerabilidades, autenticação e dashboard
"""

from fastapi import FastAPI, Depends, HTTPException, status, BackgroundTasks, Request
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
from typing import Optional, List, Dict, Any
from datetime import timedelta
import asyncio
import os
from pathlib import Path
import sqlite3

# Imports locais
from scanner import run_scan
from report_generator import generate_reports
from utils.auth import (
    authenticate_user, create_access_token, decode_token,
    get_user, create_new_user, User, ACCESS_TOKEN_EXPIRE_MINUTES
)
from utils.database import db


# Configuração da aplicação
app = FastAPI(
    title="Web Security Scanner API",
    description="Ferramenta de Avaliação de Segurança de Aplicações Web - OWASP Top 10",
    version="1.0.0"
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Templates e arquivos estáticos
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

# Criar diretório static se não existir
static_dir = Path(__file__).parent / "static"
static_dir.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

# OAuth2
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


# ============ Modelos Pydantic ============

class Token(BaseModel):
    """Token de acesso"""
    access_token: str
    token_type: str


class UserCreate(BaseModel):
    """Criação de usuário"""
    username: str
    email: str
    company: str
    password: str


class ScanRequest(BaseModel):
    """Requisição de scan"""
    target_url: HttpUrl
    max_depth: int = 3  # Sempre usar profundidade máxima


class ScanResponse(BaseModel):
    """Resposta de scan"""
    scan_id: str
    status: str
    message: str


# ============ Dependências ============

async def get_current_user(token: str = Depends(oauth2_scheme)) -> User:
    """Obtém usuário atual do token"""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    token_data = decode_token(token)
    if token_data is None or token_data.username is None:
        raise credentials_exception
    
    user = get_user(username=token_data.username)
    if user is None:
        raise credentials_exception
    
    return User(
        id=user.id,
        username=user.username,
        email=user.email,
        company=user.company,
        is_active=user.is_active
    )


# ============ Endpoints de Autenticação ============

@app.post("/token", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """Login e geração de token JWT"""
    user = authenticate_user(form_data.username, form_data.password)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={
            "sub": user.username,
            "user_id": user.id,
            "company": user.company
        },
        expires_delta=access_token_expires
    )
    
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/register", response_model=User)
async def register(user_data: UserCreate):
    """Registra novo usuário"""
    # Verifica se usuário já existe
    existing_user = get_user(user_data.username)
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered"
        )
    
    # Cria novo usuário
    new_user = create_new_user(
        username=user_data.username,
        email=user_data.email,
        company=user_data.company,
        password=user_data.password
    )
    
    return new_user


@app.get("/users/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_user)):
    """Retorna dados do usuário atual"""
    return current_user


# ============ Endpoints de Scan ============

@app.post("/api/scan", response_model=ScanResponse)
async def create_scan(
    scan_request: ScanRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user)
):
    """Inicia um novo scan de segurança"""
    
    # Adiciona scan em background
    scan_id = f"scan_{current_user.id}_{int(asyncio.get_event_loop().time())}"
    
    background_tasks.add_task(
        execute_scan,
        str(scan_request.target_url),
        scan_request.max_depth,
        current_user.id,
        current_user.username,
        current_user.company,
        scan_id
    )
    
    return ScanResponse(
        scan_id=scan_id,
        status="started",
        message="Scan iniciado com sucesso. Use o scan_id para consultar o status."
    )


async def execute_scan(
    target_url: str,
    max_depth: int,
    user_id: int,
    username: str,
    company: str,
    scan_id: str
):
    """Executa o scan (função auxiliar para background task)"""
    try:
        # Executa o scan
        results = await run_scan(target_url, max_depth)
        results['scan_id'] = scan_id
        
        # Salva no banco
        db.save_scan(results, user_id, username, company)
        
        # Gera relatórios
        generate_reports(results, scan_id)
        
    except Exception as e:
        print(f"Erro ao executar scan {scan_id}: {str(e)}")


@app.get("/api/scan/{scan_id}")
async def get_scan_results(
    scan_id: str,
    current_user: User = Depends(get_current_user)
):
    """Obtém resultados de um scan"""
    scan = db.get_scan_by_id(scan_id)
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Verifica permissão
    if scan['user_id'] != current_user.id and current_user.username != 'admin':
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this scan"
        )
    
    return scan


@app.get("/api/scans")
async def list_scans(
    limit: int = 10,
    current_user: User = Depends(get_current_user)
):
    """Lista scans do usuário"""
    if current_user.username == 'admin':
        scans = db.get_all_scans(limit)
    else:
        scans = db.get_scans_by_user(current_user.id, limit)
    
    return {"scans": scans, "total": len(scans)}


@app.get("/api/scans/company/{company}")
async def list_company_scans(
    company: str,
    limit: int = 50,
    current_user: User = Depends(get_current_user)
):
    """Lista scans de uma empresa"""
    # Apenas admin ou membros da empresa podem ver
    if current_user.username != 'admin' and current_user.company != company:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this company's scans"
        )
    
    scans = db.get_scans_by_company(company, limit)
    
    return {"scans": scans, "total": len(scans)}


@app.delete("/api/scan/{scan_id}")
async def delete_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user)
):
    """Deleta um scan"""
    scan = db.get_scan_by_id(scan_id)
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Verifica permissão
    if scan['user_id'] != current_user.id and current_user.username != 'admin':
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to delete this scan"
        )
    
    deleted = db.delete_scan(scan_id)
    
    if deleted:
        return {"message": "Scan deleted successfully"}
    else:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to delete scan"
        )


# ============ Endpoints de Relatórios ============

@app.get("/api/reports/{scan_id}/{format}")
async def download_report(
    scan_id: str,
    format: str,
    current_user: User = Depends(get_current_user)
):
    """Download de relatório em formato específico"""
    scan = db.get_scan_by_id(scan_id)
    
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    # Verifica permissão
    if scan['user_id'] != current_user.id and current_user.username != 'admin':
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this scan"
        )
    
    # Verifica formato
    valid_formats = ['json', 'csv', 'markdown', 'html']
    if format not in valid_formats:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid format. Valid formats: {', '.join(valid_formats)}"
        )
    
    # Caminho do arquivo
    extension_map = {
        'json': 'json',
        'csv': 'csv',
        'markdown': 'md',
        'html': 'html'
    }
    
    filename = f"{scan_id}_report.{extension_map[format]}"
    filepath = Path("reports") / filename
    
    if not filepath.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report file not found"
        )
    
    media_type_map = {
        'json': 'application/json',
        'csv': 'text/csv',
        'markdown': 'text/markdown',
        'html': 'text/html'
    }
    
    return FileResponse(
        filepath,
        media_type=media_type_map[format],
        filename=filename
    )


# ============ Endpoints de Estatísticas ============

@app.get("/api/statistics")
async def get_user_statistics(limit: int = 10, current_user: User = Depends(get_current_user)):
    """Estatísticas do usuário"""
    # Calcula estatísticas com base nos últimos `limit` scans
    if current_user.username == 'admin':
        # Para admin, agregamos sobre os últimos `limit` scans de todos os usuários
        # Implement using a simple query over scans table via a dedicated connection
        conn = sqlite3.connect(db.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT 
                COUNT(*) as total_scans,
                SUM(total_vulnerabilities) as total_vulnerabilities,
                SUM(critical_count) as total_critical,
                SUM(high_count) as total_high,
                SUM(medium_count) as total_medium,
                SUM(low_count) as total_low,
                AVG(risk_score) as avg_risk_score
            FROM (
                SELECT * FROM scans ORDER BY created_at DESC LIMIT ?
            ) as recent_all
        """, (limit,))
        row = cursor.fetchone()
        conn.close()

        stats = {
            'total_scans': row[0] or 0,
            'total_vulnerabilities': row[1] or 0,
            'total_critical': row[2] or 0,
            'total_high': row[3] or 0,
            'total_medium': row[4] or 0,
            'total_low': row[5] or 0,
            'avg_risk_score': row[6] or 0
        }
    else:
        stats = db.get_statistics_by_user(current_user.id, limit)
    return stats


# ============ Endpoints da Interface Web ============

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Página inicial / Dashboard"""
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Página de login"""
    return templates.TemplateResponse("login.html", {"request": request})


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    """Dashboard principal"""
    return templates.TemplateResponse("dashboard.html", {"request": request})


@app.get("/scan/{scan_id}", response_class=HTMLResponse)
async def scan_detail(request: Request, scan_id: str):
    """Página de detalhes do scan"""
    return templates.TemplateResponse("scan_detail.html", {
        "request": request,
        "scan_id": scan_id
    })


# ============ Health Check ============

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "Web Security Scanner",
        "version": "1.0.0"
    }


# ============ Inicialização ============

@app.on_event("startup")
async def startup_event():
    """Inicialização da aplicação"""
    print("=" * 60)
    print("🔒 Web Security Scanner API")
    print("=" * 60)
    print("✓ Banco de dados inicializado")
    print("✓ API disponível em: http://localhost:8000")
    print("✓ Documentação em: http://localhost:8000/docs")
    print("=" * 60)
    print("\nUsuários de teste:")
    print("  - admin / secret")
    print("  - user1 / secret")
    print("  - user2 / secret")
    print("=" * 60)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
