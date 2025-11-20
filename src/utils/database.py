"""
Database models and operations
SQLite database for storing scan history
"""

import sqlite3
import json
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone, timedelta
from pathlib import Path


# Timezone de Brasília (UTC-3)
BRAZIL_TZ = timezone(timedelta(hours=-3))


def get_brasilia_time():
    """Retorna o horário atual de Brasília"""
    return datetime.now(BRAZIL_TZ)


class Database:
    """Gerenciador de banco de dados SQLite"""
    
    def __init__(self, db_path: str = "scans.db"):
        self.db_path = db_path
        # Garantir que o diretório existe
        db_dir = Path(db_path).parent
        if db_dir != Path('.'):
            db_dir.mkdir(parents=True, exist_ok=True)
        self.init_database()
    
    def init_database(self):
        """Inicializa o banco de dados"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Tabela de scans
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                company TEXT NOT NULL,
                target_url TEXT NOT NULL,
                status TEXT NOT NULL,
                start_time TEXT NOT NULL,
                end_time TEXT,
                duration_seconds REAL,
                urls_scanned INTEGER DEFAULT 0,
                total_vulnerabilities INTEGER DEFAULT 0,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                risk_score REAL DEFAULT 0,
                scan_results TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Tabela de vulnerabilidades
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                type TEXT NOT NULL,
                severity TEXT NOT NULL,
                url TEXT NOT NULL,
                parameter TEXT,
                payload TEXT,
                description TEXT,
                evidence TEXT,
                mitigation TEXT,
                cwe TEXT,
                timestamp TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
            )
        """)
        
        # Índices para performance
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_user_id 
            ON scans(user_id)
        """)
        
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_scans_company 
            ON scans(company)
        """)
        
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_id 
            ON vulnerabilities(scan_id)
        """)
        
        conn.commit()
        conn.close()
    
    def save_scan(self, scan_results: Dict[str, Any], user_id: int, username: str, company: str) -> int:
        """Salva resultado de scan no banco"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        stats = scan_results.get('statistics', {})
        by_severity = stats.get('by_severity', {})
        
        cursor.execute("""
            INSERT INTO scans (
                scan_id, user_id, username, company, target_url, status,
                start_time, end_time, duration_seconds, urls_scanned,
                total_vulnerabilities, critical_count, high_count, medium_count,
                low_count, info_count, risk_score, scan_results
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_results.get('scan_id'),
            user_id,
            username,
            company,
            scan_results.get('target'),
            scan_results.get('status'),
            scan_results.get('start_time'),
            scan_results.get('end_time'),
            scan_results.get('duration_seconds'),
            scan_results.get('urls_scanned'),
            stats.get('total', 0),
            by_severity.get('critical', 0),
            by_severity.get('high', 0),
            by_severity.get('medium', 0),
            by_severity.get('low', 0),
            by_severity.get('info', 0),
            stats.get('risk_score', 0),
            json.dumps(scan_results)
        ))
        
        scan_db_id = cursor.lastrowid
        
        # Salva vulnerabilidades
        for vuln in scan_results.get('vulnerabilities', []):
            cursor.execute("""
                INSERT INTO vulnerabilities (
                    scan_id, type, severity, url, parameter, payload,
                    description, evidence, mitigation, cwe, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_results.get('scan_id'),
                vuln.get('type'),
                vuln.get('severity'),
                vuln.get('url'),
                vuln.get('parameter'),
                vuln.get('payload'),
                vuln.get('description'),
                vuln.get('evidence'),
                vuln.get('mitigation'),
                vuln.get('cwe'),
                vuln.get('timestamp')
            ))
        
        conn.commit()
        conn.close()
        
        return scan_db_id
    
    def get_scan_by_id(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Busca scan por ID"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM scans WHERE scan_id = ?
        """, (scan_id,))
        
        row = cursor.fetchone()
        conn.close()
        
        if row:
            scan = dict(row)
            if scan['scan_results']:
                scan['scan_results'] = json.loads(scan['scan_results'])
            return scan
        
        return None
    
    def get_scans_by_user(self, user_id: int, limit: int = 10) -> List[Dict[str, Any]]:
        """Busca scans de um usuário"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM scans 
            WHERE user_id = ? 
            ORDER BY created_at DESC 
            LIMIT ?
        """, (user_id, limit))
        
        rows = cursor.fetchall()
        conn.close()
        
        scans = []
        for row in rows:
            scan = dict(row)
            if scan['scan_results']:
                scan['scan_results'] = json.loads(scan['scan_results'])
            scans.append(scan)
        
        return scans
    
    def get_scans_by_company(self, company: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Busca scans de uma empresa"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM scans 
            WHERE company = ? 
            ORDER BY created_at DESC 
            LIMIT ?
        """, (company, limit))
        
        rows = cursor.fetchall()
        conn.close()
        
        scans = []
        for row in rows:
            scan = dict(row)
            if scan['scan_results']:
                scan['scan_results'] = json.loads(scan['scan_results'])
            scans.append(scan)
        
        return scans
    
    def get_all_scans(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Busca todos os scans"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM scans 
            ORDER BY created_at DESC 
            LIMIT ?
        """, (limit,))
        
        rows = cursor.fetchall()
        conn.close()
        
        scans = []
        for row in rows:
            scan = dict(row)
            # Não carrega scan_results completo para lista
            scan.pop('scan_results', None)
            scans.append(scan)
        
        return scans
    
    def get_statistics_by_user(self, user_id: int, limit: int = 10) -> Dict[str, Any]:
        """Estatísticas de scans de um usuário calculadas nos últimos `limit` scans"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Agregar apenas os últimos `limit` scans para o usuário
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
                SELECT * FROM scans WHERE user_id = ? ORDER BY created_at DESC LIMIT ?
            ) as recent
        """, (user_id, limit))

        row = cursor.fetchone()
        conn.close()

        return {
            'total_scans': row[0] or 0,
            'total_vulnerabilities': row[1] or 0,
            'total_critical': row[2] or 0,
            'total_high': row[3] or 0,
            'total_medium': row[4] or 0,
            'total_low': row[5] or 0,
            'avg_risk_score': row[6] or 0
        }
    
    def delete_scan(self, scan_id: str) -> bool:
        """Deleta um scan"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Deleta vulnerabilidades primeiro
        cursor.execute("DELETE FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
        
        # Deleta scan
        cursor.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        
        deleted = cursor.rowcount > 0
        
        conn.commit()
        conn.close()
        
        return deleted


# Instância global do banco
db = Database(db_path="database/scans.db")
