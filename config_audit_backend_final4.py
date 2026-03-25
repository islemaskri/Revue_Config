"""
Plateforme d'Automatisation de la Revue de Configuration - Moteur Avancé v2.0
Parseurs spécifiques, règles YAML extensibles, scoring CVSS, détection CVE
"""

from flask import Flask, request, jsonify, send_file, g
from flask_cors import CORS
from datetime import datetime, timedelta
import json, re, os, sys, platform, glob, hashlib, uuid
from pathlib import Path
from io import BytesIO
from functools import wraps
from typing import Dict, List, Any, Optional, Tuple
import configparser as cp
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import yaml
except ImportError:
    print("[WARNING] PyYAML not installed. pip install pyyaml")
    yaml = None

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER

import psycopg2
from psycopg2.extras import RealDictCursor, Json
import psycopg2.pool

import jwt as pyjwt

app = Flask(__name__)
CORS(app, supports_credentials=True)

# ─── Configuration ────────────────────────────────────────────────────────────
app.config['SECRET_KEY']      = os.environ.get('SECRET_KEY', 'config-audit-secret-key-change-in-prod')
app.config['JWT_EXPIRE_HOURS'] = int(os.environ.get('JWT_EXPIRE_HOURS', 24))
app.config['MAX_WORKERS']     = int(os.environ.get('MAX_WORKERS', 4))
app.config['RULES_DIR']       = os.environ.get('RULES_DIR', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'security_rules'))

DB_CONFIG = {
    'host':     os.environ.get('DB_HOST',     'localhost'),
    'port':     int(os.environ.get('DB_PORT', 5432)),
    'dbname':   os.environ.get('DB_NAME',     'config_audit'),
    'user':     os.environ.get('DB_USER',     'postgres'),
    'password': os.environ.get('DB_PASSWORD', '1234'),
}

db_pool = None

def get_pool():
    global db_pool
    if db_pool is None:
        try:
            db_pool = psycopg2.pool.ThreadedConnectionPool(minconn=1, maxconn=10, **DB_CONFIG)
        except Exception as e:
            print(f"[DB] Pool creation failed: {e}")
    return db_pool

def get_db():
    if 'db' not in g:
        pool = get_pool()
        if pool:
            g.db = pool.getconn()
            g.db.autocommit = False
    return g.get('db')

@app.teardown_appcontext
def close_db(error):
    db = g.pop('db', None)
    if db is not None:
        pool = get_pool()
        if pool:
            pool.putconn(db)

IS_WINDOWS = sys.platform.startswith('win') or os.name == 'nt'
OS_NAME    = platform.system()

DEFAULT_PATHS = {
    'Windows': [r'C:\Windows\System32\drivers\etc', r'C:\ProgramData\MySQL\MySQL Server 8.0', r'C:\nginx\conf', r'C:\Program Files\OpenSSH', r'C:\ProgramData\PostgreSQL', r'C:\Apache24\conf'],
    'Linux':  ['/etc', '/etc/ssh', '/etc/mysql', '/opt/nginx/conf', '/var/lib/postgres', '/etc/apache2'],
    'Darwin': ['/etc', '/etc/ssh', '/usr/local/etc', '/opt/homebrew/etc'],
}

# ─── Schema SQL (identique à l'existant) ─────────────────────────────────────
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY, username VARCHAR(80) UNIQUE NOT NULL,
    email VARCHAR(120) UNIQUE NOT NULL, password_hash VARCHAR(256) NOT NULL,
    role VARCHAR(20) DEFAULT 'analyst', is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(), last_login TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS user_sessions (
    id SERIAL PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    jti VARCHAR(64) UNIQUE NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW(), revoked BOOLEAN DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS analyses (
    id SERIAL PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    filename VARCHAR(512), filepath TEXT, detected_type VARCHAR(50),
    benchmark VARCHAR(200), compliance_score NUMERIC(5,2),
    total_rules INTEGER, compliant_count INTEGER, non_compliant_count INTEGER,
    severity_breakdown JSONB, results JSONB, summary JSONB,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS pdf_reports (
    id SERIAL PRIMARY KEY, analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    filename VARCHAR(256), file_data BYTEA NOT NULL, file_size INTEGER,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_analyses_user ON analyses(user_id);
CREATE INDEX IF NOT EXISTS idx_analyses_date ON analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_type ON analyses(detected_type);
CREATE INDEX IF NOT EXISTS idx_pdf_analysis  ON pdf_reports(analysis_id);
CREATE INDEX IF NOT EXISTS idx_sessions_jti  ON user_sessions(jti);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);
"""

def init_db():
    db = get_db()
    if not db:
        print("[DB] Cannot init — no connection"); return False
    try:
        cur = db.cursor()
        cur.execute(SCHEMA_SQL)
        cur.execute("SELECT id FROM users WHERE username='admin'")
        if not cur.fetchone():
            pwd_hash = hash_password('Admin@1234')
            cur.execute("INSERT INTO users (username, email, password_hash, role) VALUES ('admin','admin@configaudit.local',%s,'admin')", (pwd_hash,))
            print("[DB] Default admin created — login: admin / Admin@1234")
        db.commit()
        print("[DB] Schema initialized"); return True
    except Exception as e:
        db.rollback(); print(f"[DB] Init error: {e}"); return False

# ─── Auth Helpers (identiques) ────────────────────────────────────────────────
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def generate_token(user: dict) -> str:
    jti = str(uuid.uuid4())
    payload = {'sub': user['id'], 'username': user['username'], 'role': user['role'], 'jti': jti,
               'iat': datetime.utcnow(), 'exp': datetime.utcnow() + timedelta(hours=app.config['JWT_EXPIRE_HOURS'])}
    token = pyjwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')
    db = get_db()
    if db:
        try:
            cur = db.cursor()
            cur.execute("INSERT INTO user_sessions (user_id, jti, expires_at) VALUES (%s, %s, %s)", (user['id'], jti, payload['exp']))
            db.commit()
        except Exception: db.rollback()
    return token

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        if not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Token manquant'}), 401
        token = auth_header[7:]
        try:
            payload = pyjwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        except pyjwt.ExpiredSignatureError:
            return jsonify({'error': 'Token expiré'}), 401
        except pyjwt.InvalidTokenError:
            return jsonify({'error': 'Token invalide'}), 401
        db = get_db()
        if db:
            cur = db.cursor(cursor_factory=RealDictCursor)
            cur.execute("SELECT s.revoked, u.id, u.username, u.email, u.role, u.is_active FROM user_sessions s JOIN users u ON u.id = s.user_id WHERE s.jti = %s AND s.expires_at > NOW()", (payload.get('jti'),))
            row = cur.fetchone()
            if not row or row['revoked'] or not row['is_active']:
                return jsonify({'error': 'Session invalide ou révoquée'}), 401
            g.current_user = dict(row)
        else:
            g.current_user = {'id': payload['sub'], 'username': payload['username'], 'role': payload['role']}
        return f(*args, **kwargs)
    return decorated

def require_admin(f):
    @wraps(f)
    @require_auth
    def decorated(*args, **kwargs):
        if g.current_user.get('role') != 'admin':
            return jsonify({'error': 'Accès admin requis'}), 403
        return f(*args, **kwargs)
    return decorated

# ─── DB Save Helpers (identiques) ─────────────────────────────────────────────
def save_analysis(result: dict, user_id: int = None):
    db = get_db()
    if not db: return None
    try:
        summary = result.get('summary', {})
        cur = db.cursor()
        cur.execute("""INSERT INTO analyses (user_id, filename, filepath, detected_type, benchmark, compliance_score, total_rules, compliant_count, non_compliant_count, severity_breakdown, results, summary) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
            (user_id, result.get('filename'), result.get('filepath'), result.get('detected_type'), result.get('benchmark'),
             summary.get('compliance_score', 0), summary.get('total_rules', 0), summary.get('compliant', 0), summary.get('non_compliant', 0),
             Json(summary.get('severity_breakdown', {})), Json(result.get('results', [])), Json(summary)))
        analysis_id = cur.fetchone()[0]; db.commit(); return analysis_id
    except Exception as e:
        db.rollback(); print(f"[DB] save_analysis error: {e}"); return None

def save_pdf(analysis_id, pdf_bytes, filename, user_id=None):
    db = get_db()
    if not db: return None
    try:
        cur = db.cursor()
        cur.execute("INSERT INTO pdf_reports (analysis_id, user_id, filename, file_data, file_size) VALUES (%s,%s,%s,%s,%s) RETURNING id",
            (analysis_id, user_id, filename, psycopg2.Binary(pdf_bytes), len(pdf_bytes)))
        pdf_id = cur.fetchone()[0]; db.commit(); return pdf_id
    except Exception as e:
        db.rollback(); print(f"[DB] save_pdf error: {e}"); return None


# ══════════════════════════════════════════════════════════════════════════════
# ADVANCED PARSERS
# ══════════════════════════════════════════════════════════════════════════════

class BaseConfigParser:
    """Base class for all config parsers"""
    def __init__(self, content: str, filename: str = ""):
        self.content = content
        self.filename = filename
        self.parsed_data = {}
        self.parse_errors = []
    def parse(self) -> Dict[str, Any]:
        return self.parsed_data
    def get_value(self, key: str, default=None):
        return self.parsed_data.get(key, default)
    def has_directive(self, directive: str) -> bool:
        return directive in self.parsed_data

class SSHConfigParser(BaseConfigParser):
    def parse(self) -> Dict[str, Any]:
        try:
            for line in self.content.split('\n'):
                line = line.strip()
                if not line or line.startswith('#'): continue
                parts = line.split(None, 1)
                if len(parts) >= 2:
                    key, val = parts[0], parts[1]
                    if key in self.parsed_data:
                        if not isinstance(self.parsed_data[key], list):
                            self.parsed_data[key] = [self.parsed_data[key]]
                        self.parsed_data[key].append(val)
                    else:
                        self.parsed_data[key] = val
        except Exception as e:
            self.parse_errors.append(f"SSH parse error: {e}")
        return self.parsed_data

class INIConfigParser(BaseConfigParser):
    def parse(self) -> Dict[str, Any]:
        try:
            config = cp.ConfigParser(allow_no_value=True, strict=False)
            config.read_string(self.content)
            for section in config.sections():
                self.parsed_data[section] = {}
                for key, value in config.items(section):
                    self.parsed_data[section][key] = value
        except Exception as e:
            self.parse_errors.append(f"INI parse error: {e}")
        return self.parsed_data

class NginxConfigParser(BaseConfigParser):
    def parse(self) -> Dict[str, Any]:
        try:
            self.parsed_data['directives'] = []
            self.parsed_data['servers'] = []
            in_server = False; current = []
            for line in self.content.split('\n'):
                line = line.strip()
                if not line or line.startswith('#'): continue
                # Extract key-value directives
                m = re.match(r'^(\w[\w_]*)\s+(.+?);?\s*$', line)
                if m and not in_server:
                    self.parsed_data[m.group(1)] = m.group(2).rstrip(';')
                if 'server {' in line or 'server{' in line:
                    in_server = True; current = []
                elif '}' in line and in_server:
                    in_server = False; self.parsed_data['servers'].append(current)
                elif in_server:
                    current.append(line)
                    m2 = re.match(r'^\s*(\w[\w_]*)\s+(.+?);?\s*$', line)
                    if m2:
                        self.parsed_data[m2.group(1)] = m2.group(2).rstrip(';')
                self.parsed_data['directives'].append(line)
        except Exception as e:
            self.parse_errors.append(f"Nginx parse error: {e}")
        return self.parsed_data

class ApacheConfigParser(BaseConfigParser):
    def parse(self) -> Dict[str, Any]:
        try:
            self.parsed_data['directives'] = []
            self.parsed_data['modules'] = []
            for line in self.content.split('\n'):
                line = line.strip()
                if not line or line.startswith('#'): continue
                if line.startswith('LoadModule'):
                    parts = line.split()
                    if len(parts) >= 2: self.parsed_data['modules'].append(parts[1])
                m = re.match(r'^(\w[\w_]*)\s+(.+?)$', line)
                if m:
                    self.parsed_data[m.group(1)] = m.group(2)
                self.parsed_data['directives'].append(line)
        except Exception as e:
            self.parse_errors.append(f"Apache parse error: {e}")
        return self.parsed_data

class DockerfileParser(BaseConfigParser):
    def parse(self) -> Dict[str, Any]:
        try:
            self.parsed_data['instructions'] = []
            self.parsed_data['base_image'] = None
            self.parsed_data['exposed_ports'] = []
            self.parsed_data['env_vars'] = {}
            self.parsed_data['has_user'] = False
            for line in self.content.split('\n'):
                line = line.strip()
                if not line or line.startswith('#'): continue
                parts = line.split(None, 1)
                if not parts: continue
                instr = parts[0].upper()
                args = parts[1] if len(parts) > 1 else ""
                self.parsed_data['instructions'].append({'instruction': instr, 'args': args})
                if instr == 'FROM': self.parsed_data['base_image'] = args
                elif instr == 'EXPOSE': self.parsed_data['exposed_ports'].extend(args.split())
                elif instr == 'USER':
                    self.parsed_data['USER'] = args
                    self.parsed_data['has_user'] = True
                elif instr == 'ENV':
                    if '=' in args:
                        k, v = args.split('=', 1)
                        self.parsed_data['env_vars'][k.strip()] = v.strip()
                elif instr == 'HEALTHCHECK':
                    self.parsed_data['HEALTHCHECK'] = args
        except Exception as e:
            self.parse_errors.append(f"Dockerfile parse error: {e}")
        return self.parsed_data

class SysctlParser(BaseConfigParser):
    def parse(self) -> Dict[str, Any]:
        try:
            for line in self.content.split('\n'):
                line = line.strip()
                if not line or line.startswith('#') or line.startswith(';'): continue
                m = re.match(r'^([\w.]+)\s*=\s*(.+)$', line)
                if m:
                    self.parsed_data[m.group(1).strip()] = m.group(2).strip()
        except Exception as e:
            self.parse_errors.append(f"sysctl parse error: {e}")
        return self.parsed_data

class GenericParser(BaseConfigParser):
    """Fallback parser - extracts key=value and key value patterns"""
    def parse(self) -> Dict[str, Any]:
        try:
            for line in self.content.split('\n'):
                line = line.strip()
                if not line or line.startswith('#') or line.startswith(';') or line.startswith('//'): continue
                # key = value
                m = re.match(r'^([\w.@_-]+)\s*[=:]\s*(.+?)$', line)
                if m:
                    self.parsed_data[m.group(1).strip()] = m.group(2).strip()
                    continue
                # key value (space-separated)
                parts = line.split(None, 1)
                if len(parts) == 2:
                    self.parsed_data[parts[0]] = parts[1]
        except Exception as e:
            self.parse_errors.append(f"Generic parse error: {e}")
        return self.parsed_data

PARSER_MAP = {
    'ssh': SSHConfigParser, 'linux': SysctlParser,
    'mysql': INIConfigParser, 'mariadb': INIConfigParser, 'postgresql': GenericParser,
    'nginx': NginxConfigParser, 'apache': ApacheConfigParser,
    'docker': DockerfileParser, 'container': DockerfileParser,
    'network': GenericParser, 'web': NginxConfigParser,
}

def create_parser(config_type: str, content: str, filename: str = "") -> BaseConfigParser:
    cls = PARSER_MAP.get(config_type, GenericParser)
    return cls(content, filename)



# ══════════════════════════════════════════════════════════════════════════════
# ─── YAML RULES ENGINE ────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════

class YamlRulesEngine:
    """
    Charge les règles depuis les fichiers YAML du dossier security_rules/.
    Supporte les types de vérification :
      directive     - clé/valeur parsée (equals, exists, not_equals, less_than_or_equal, contains, not_contains, equals_or_better)
      pattern       - regex doit être présente dans le contenu brut
      pattern_absent- regex ne doit PAS être présente
      context       - vérification contextuelle (permissions fichier, etc.)
    """

    # Correspondance config_type → nom fichier YAML
    TYPE_TO_FILE = {
        'ssh':         'rules_ssh.yaml',
        'linux':       'rules_linux.yaml',
        'mysql':       'rules_mysql.yaml',
        'mariadb':     'rules_mysql.yaml',
        'web':         'rules_web.yaml',
        'nginx':       'rules_web.yaml',
        'apache':      'rules_web.yaml',
        'network':     'rules_network.yaml',
        'container':   'rules_container.yaml',
        'docker':      'rules_container.yaml',
        'dockerfile':  'rules_container.yaml',
        'postgresql':  'rules_postgresql.yaml',
        'database':    'rules_postgresql.yaml',
        'redis':       'rules_redis.yaml',
        'kubernetes':  'rules_kubernetes.yaml',
        'k8s':         'rules_kubernetes.yaml',
        'terraform':   'rules_terraform.yaml',
        'tf':          'rules_terraform.yaml',
    }

    def __init__(self, rules_dir: str):
        self.rules_dir = Path(rules_dir)
        self._cache: dict = {}           # config_type → list of rule dicts
        self._loaded_files: list = []
        self._load_all()

    def _load_all(self):
        if yaml is None:
            print("[YAML] PyYAML non installé — utilisation des règles intégrées uniquement")
            return
        if not self.rules_dir.exists():
            print(f"[YAML] Dossier '{self.rules_dir}' introuvable — utilisation des règles intégrées")
            return
        for yaml_file in self.rules_dir.glob('*.yaml'):
            self._load_file(yaml_file)
        total = sum(len(v) for v in self._cache.values())
        if total:
            print(f"[YAML] {total} règles chargées depuis {len(self._loaded_files)} fichier(s) : {', '.join(self._loaded_files)}")
        else:
            print("[YAML] Aucune règle YAML trouvée — utilisation des règles intégrées")

    def _load_file(self, path: Path):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = yaml.safe_load(f)
            if not isinstance(data, dict):
                return
            config_type = data.get('config_type', '').strip().lower().rstrip('\r')
            rules = data.get('rules', [])
            if not config_type or not rules:
                return
            if config_type not in self._cache:
                self._cache[config_type] = []
            self._cache[config_type].extend(rules)
            self._loaded_files.append(path.name)
            print(f"[YAML] {path.name} → {len(rules)} règles ({config_type})")
        except Exception as e:
            print(f"[YAML] Erreur lors du chargement de {path.name} : {e}")

    def get_rules(self, config_type: str) -> list:
        """Retourne les règles YAML pour un type, ou [] si aucune."""
        # Essai direct
        rules = self._cache.get(config_type, [])
        if rules:
            return rules
        # Alias (ex: nginx → web, docker → container)
        yaml_file = self.TYPE_TO_FILE.get(config_type, '')
        for ct, file_name in self.TYPE_TO_FILE.items():
            if file_name == yaml_file and ct in self._cache:
                return self._cache[ct]
        return []

    def has_rules(self, config_type: str) -> bool:
        return len(self.get_rules(config_type)) > 0

    def loaded_types(self) -> list:
        return list(self._cache.keys())


# ── Instanciation globale du moteur YAML ──────────────────────────────────────
_yaml_engine = YamlRulesEngine(app.config['RULES_DIR'])


# ══════════════════════════════════════════════════════════════════════════════
# ─── ÉVALUATEUR DE RÈGLES YAML ────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════

def _get_parsed_value(parsed_data: dict, key: str):
    """
    Cherche une clé dans parsed_data (sensible à la casse puis insensible).
    Gère les parseurs INI (sections imbriquées) et les parseurs plats.
    """
    # Recherche directe
    if key in parsed_data:
        return parsed_data[key]
    # Insensible à la casse
    key_lower = key.lower()
    for k, v in parsed_data.items():
        if k.lower() == key_lower:
            return v
        # INI : chercher dans les sous-sections (ex: mysqld.bind-address)
        if isinstance(v, dict):
            for sk, sv in v.items():
                if sk.lower() == key_lower:
                    return sv
    return None


def _check_yaml_rule(rule: dict, parsed_data: dict, raw_content: str) -> tuple:
    """
    Évalue une règle YAML et retourne (is_compliant: bool, evidence: str).

    Types supportés :
      directive     → vérifie une valeur parsée
      pattern       → regex doit être trouvée dans le contenu brut
      pattern_absent→ regex ne doit PAS être trouvée
      context       → vérification contextuelle (skip, toujours conforme par défaut)
    """
    check = rule.get('check', {})
    check_type = check.get('type', 'pattern')
    content_lower = raw_content.lower()

    # ── DIRECTIVE ─────────────────────────────────────────────────────────────
    if check_type == 'directive':
        key      = check.get('key', '')
        expected = str(check.get('value', '')).lower().strip()
        operator = check.get('operator', 'equals')

        actual_raw = _get_parsed_value(parsed_data, key)

        # EXISTS — la directive doit simplement être présente
        if operator == 'exists':
            if actual_raw is not None:
                return True, f"Directive '{key}' présente : {actual_raw}"
            else:
                return False, f"Directive '{key}' absente de la configuration"

        if actual_raw is None:
            return False, f"Directive '{key}' non trouvée dans la configuration"

        actual = str(actual_raw).lower().strip()

        if operator == 'equals':
            ok = actual == expected
            return ok, f"'{key}' = '{actual_raw}'" + ("" if ok else f" (attendu : '{expected}')")

        if operator == 'not_equals':
            ok = actual != expected
            return ok, f"'{key}' = '{actual_raw}'" + ("" if ok else f" (ne doit pas être '{expected}')")

        if operator == 'contains':
            ok = expected in actual
            return ok, f"'{key}' = '{actual_raw}'" + ("" if ok else f" (doit contenir '{expected}')")

        if operator == 'not_contains':
            ok = expected not in actual
            return ok, f"'{key}' = '{actual_raw}'" + ("" if ok else f" (ne doit pas contenir '{expected}')")

        if operator == 'less_than_or_equal':
            try:
                ok = float(actual) <= float(expected)
                return ok, f"'{key}' = {actual_raw}" + ("" if ok else f" (doit être ≤ {expected})")
            except ValueError:
                return False, f"'{key}' = '{actual_raw}' (valeur non numérique)"

        if operator == 'equals_or_better':
            # Pour les niveaux (ex: LogLevel INFO >= VERBOSE)
            levels = ['quiet', 'fatal', 'error', 'info', 'verbose', 'debug', 'debug1', 'debug2', 'debug3']
            try:
                ai = levels.index(actual)
                ei = levels.index(expected)
                ok = ai >= ei
                return ok, f"'{key}' = '{actual_raw}'" + ("" if ok else f" (doit être >= '{expected}')")
            except ValueError:
                ok = actual == expected
                return ok, f"'{key}' = '{actual_raw}'"

        # Fallback
        return actual == expected, f"'{key}' = '{actual_raw}'"

    # ── PATTERN (regex présente) ───────────────────────────────────────────────
    if check_type == 'pattern':
        pattern = check.get('pattern', '')
        try:
            match = bool(re.search(pattern, raw_content, re.IGNORECASE | re.MULTILINE))
            if match:
                return True, f"Pattern trouvé : {pattern}"
            else:
                return False, f"Pattern non trouvé : {pattern}"
        except re.error as e:
            return False, f"Erreur regex : {e}"

    # ── PATTERN_ABSENT (regex ne doit PAS être présente) ──────────────────────
    if check_type == 'pattern_absent':
        pattern = check.get('pattern', '')
        try:
            match = bool(re.search(pattern, raw_content, re.IGNORECASE | re.MULTILINE))
            if not match:
                return True, f"Pattern dangereux absent (OK) : {pattern}"
            else:
                return False, f"Pattern dangereux détecté : {pattern}"
        except re.error as e:
            return False, f"Erreur regex : {e}"

    # ── CONTEXT (permissions fichier, OS, etc.) ────────────────────────────────
    if check_type == 'context':
        # On ne peut pas vérifier les permissions fichier depuis le contenu seul
        # → on marque comme "non vérifiable" mais conforme par défaut
        return True, "Vérification contextuelle (non applicable en analyse statique)"

    return False, f"Type de vérification inconnu : {check_type}"




def _build_finding(rule: dict, is_compliant: bool, evidence: str) -> str:
    """
    Construit le titre 'finding' basé sur ce que l'analyse a réellement trouvé.
    
    - Non-conforme : décrit ce qui a été trouvé de problématique (anomalie réelle).
    - Conforme     : décrit ce qui a été vérifié et est correct.
    
    Priorité des sources :
      1. finding  explicite dans la règle (règles Python legacy)
      2. description de la règle adaptée selon résultat
      3. evidence retournée par le vérificateur
      4. name de la règle comme fallback ultime
    """
    name = rule.get('name', '')

    if is_compliant:
        # ── Conforme : titre positif basé sur ce qui a été vérifié ────────────
        # Utiliser l'évidence si elle est informative
        if evidence and not evidence.startswith('Vérification') and not evidence.startswith('Pattern'):
            return evidence
        # Sinon construire un titre positif depuis le nom de la règle
        return f"{name} — conforme"
    else:
        # ── Non-conforme : titre basé sur l'anomalie détectée ─────────────────
        # 1. finding explicite dans la règle (règles legacy Python)
        explicit_finding = rule.get('finding', '')
        if explicit_finding and explicit_finding != name:
            return explicit_finding

        # 2. Construire depuis l'evidence (ce que le vérificateur a trouvé)
        if evidence and evidence not in ('Vérification générique', 'Erreur lors de la vérification'):
            # L'evidence décrit déjà la non-conformité concrète
            return evidence

        # 3. description de la règle (ce qu'elle est censée vérifier)
        description = rule.get('description', '')
        if description and description != name:
            return description

        # 4. Fallback : nom de la règle
        return name


def _build_source_label(rule: dict) -> str:
    """Construit le label source à partir des IDs de référentiels."""
    parts = []
    if rule.get('benchmark'):
        parts.append(rule['benchmark'])
    if rule.get('cis_id'):
        parts.append(f"CIS {rule['cis_id']}")
    if rule.get('nist_id'):
        parts.append(f"NIST {rule['nist_id']}")
    if rule.get('owasp_id'):
        parts.append(f"OWASP {rule['owasp_id']}")
    return ' | '.join(parts) if parts else 'Security Best Practice'


def _build_rich_recommendation(rule: dict, is_compliant: bool) -> str:
    """
    Construit une recommandation enrichie et explicative.
    Si conforme → message positif.
    Si non-conforme → description + recommandation + commande de correction.
    """
    if is_compliant:
        return f"✓ Configuration conforme — {rule.get('name', '')} est correctement configuré."

    remediation = rule.get('remediation', {})
    reco        = remediation.get('recommendation', '')
    fix_cmd     = remediation.get('fix_command', '')
    description = rule.get('description', '')
    severity    = rule.get('severity', 'MEDIUM')
    cis_id      = rule.get('cis_id', '')
    nist_id     = rule.get('nist_id', '')

    sev_context = {
        'CRITICAL': 'Cette non-conformité est CRITIQUE et doit être corrigée immédiatement. Elle expose directement le système à des attaques.',
        'HIGH':     'Cette non-conformité est de niveau ÉLEVÉ. Elle représente un risque significatif et doit être traitée en priorité.',
        'MEDIUM':   'Cette non-conformité est de niveau MOYEN. Elle doit être corrigée dans les meilleurs délais.',
        'LOW':      'Cette non-conformité est de niveau FAIBLE. Elle représente un risque limité mais doit être corrigée.',
    }.get(severity, '')

    lines = []

    # Contexte de sévérité
    if sev_context:
        lines.append(sev_context)

    # Description technique
    if description and description != rule.get('name', ''):
        lines.append(f"Problème identifié : {description}")

    # Recommandation principale
    if reco:
        lines.append(f"Action recommandée : {reco}")

    # Commande de correction
    if fix_cmd:
        fix_clean = fix_cmd.strip().replace('\n', ' | ')
        lines.append(f"Correction : {fix_clean}")

    # Références normatives
    refs = []
    if cis_id:
        refs.append(f"CIS Benchmark section {cis_id}")
    if nist_id:
        refs.append(f"NIST SP 800-53 contrôle {nist_id}")
    if rule.get('owasp_id'):
        refs.append(f"OWASP Top 10 {rule['owasp_id']}")
    if refs:
        lines.append(f"Références : {', '.join(refs)}")

    return ' | '.join(lines) if lines else reco or 'Voir la documentation de sécurité.'

def analyze_yaml_rules(config_type: str, content: str, parsed_data: dict) -> list:
    """
    Lance l'analyse avec les règles YAML pour un type donné.
    Retourne une liste de résultats au format standard frontend.
    """
    rules = _yaml_engine.get_rules(config_type)
    results = []
    for rule in rules:
        is_compliant, evidence = _check_yaml_rule(rule, parsed_data, content)
        remediation = rule.get('remediation', {})
        risk = rule.get('risk', {})
        results.append({
            'rule_id':        rule.get('id', ''),
            'name':           rule.get('name', ''),
            'category':       rule.get('category', ''),
            'finding':        _build_finding(rule, is_compliant, evidence),
            'compliant':      is_compliant,
            'evidence':       evidence,
            'severity':       rule.get('severity', 'MEDIUM'),
            'recommendation': _build_rich_recommendation(rule, is_compliant),
            'fix_command':    remediation.get('fix_command', ''),
            'benchmark':      rule.get('benchmark', ''),
            'cis_id':         rule.get('cis_id', ''),
            'nist_id':        rule.get('nist_id', ''),
            'owasp_id':       rule.get('owasp_id', ''),
            'cvss_score':     risk.get('cvss_score', 0.0),
            'source':         _build_source_label(rule),
        })
    return results


CONFIG_EXTENSIONS = [
    ".conf", ".cfg", ".config", ".ini", ".yaml", ".yml", ".toml", ".json",
    ".properties", ".env", ".env.local", ".env.production", ".env.dev", ".env.test",
    ".xml", ".sh", ".bash", ".zsh", ".ksh", ".ps1", ".bat", ".cmd",
    ".acl", ".rules", ".fw", ".iptables", ".pf", ".nft",
    ".htaccess", ".htpasswd",
    "sshd_config", "ssh_config", "sysctl.conf", "sudoers", "fstab",
    "hosts", "passwd", "shadow", "group", "login.defs",
    "my.cnf", "postgresql.conf", "pg_hba.conf", "mongod.conf", "redis.conf",
    "nginx.conf", "apache2.conf", "httpd.conf", "web.config",
    "Dockerfile", "docker-compose.yml", "kubeconfig",
]

# Extensions reconnues (pour filtrage rapide)
SCAN_EXTENSIONS = {
    ".conf", ".cfg", ".config", ".ini", ".yaml", ".yml", ".toml", ".json",
    ".properties", ".env", ".xml", ".sh", ".bash", ".zsh", ".ksh",
    ".ps1", ".bat", ".cmd", ".acl", ".rules", ".fw", ".iptables", ".pf", ".nft",
    ".htaccess", ".htpasswd",
}

# Noms de fichiers exacts reconnus (sans extension ou noms spéciaux)
SCAN_EXACT_NAMES = {
    "sshd_config", "ssh_config", "sudoers", "fstab", "hosts",
    "passwd", "shadow", "group", "login.defs", "my.cnf",
    "postgresql.conf", "pg_hba.conf", "mongod.conf", "redis.conf",
    "nginx.conf", "apache2.conf", "httpd.conf", "web.config",
    "Dockerfile", "kubeconfig", ".htaccess", ".htpasswd",
}

# Préfixes de noms reconnus (ex: docker-compose.override.yml)
SCAN_NAME_PREFIXES = ("docker-compose", "sysctl", "apache", "httpd")

# Patterns glob conservés pour rglob (compatibilité)
SCAN_PATTERNS = [
    "*.conf", "*.cfg", "*.config", "*.ini", "*.yaml", "*.yml", "*.toml",
    "*.json", "*.properties", "*.env", "*.env.*", "*.xml",
    "*.sh", "*.bash", "*.zsh", "*.ps1", "*.bat", "*.cmd",
    "*.acl", "*.rules", "*.fw", "*.iptables", "*.pf", "*.nft",
    ".htaccess", ".htpasswd",
    "*sshd_config", "*ssh_config", "sysctl*",
    "my.cnf", "pg_hba.conf", "postgresql.conf", "mongod.conf", "redis.conf",
    "nginx.conf", "apache*.conf", "httpd.conf", "web.config",
    "Dockerfile", "docker-compose*", "kubeconfig",
]

SECURITY_BENCHMARKS = {
    "linux": {
        "name": "Audit de Sécurité CIS Linux/Unix",
        "keywords": ["permitrootlogin","sshd","protocol","pass_max_days","ip_forward","sysctl","pam","login.defs","sudoers","umask","cron","auditd","selinux","apparmor","nodev","nosuid","noexec","fstab","mount"],
        "rules": [
            {"id":"1.1","category":"Système de fichiers","check":"separate_tmp_partition","name":"Partition /tmp dédiée","finding":"Absence de partition /tmp séparée","severity":"MEDIUM","recommendation":"L'utilisation d'une partition séparée pour /tmp empêche le débordement de données temporaires de saturer la partition racine. Action : Créez une partition dédiée et montez-la sur /tmp dans /etc/fstab."},
            {"id":"1.2","category":"Système de fichiers","check":"nodev_tmp","name":"Option de montage nodev","finding":"Option nodev manquante sur /tmp","severity":"MEDIUM","recommendation":"L'option 'nodev' empêche la création de fichiers spéciaux de périphériques sur /tmp. Action : Ajoutez 'nodev' aux options de montage de /tmp dans /etc/fstab (ex: defaults,nodev,nosuid,noexec)."},
            {"id":"2.1","category":"Services","check":"disable_unused_services","name":"Services inutiles","finding":"Services non essentiels ou dangereux activés","severity":"HIGH","recommendation":"Réduisez la surface d'attaque en désactivant les services non essentiels. Action : Identifiez les services avec 'systemctl list-unit-files --type=service' et désactivez-les avec 'systemctl disable --now <service_name>'."},
            {"id":"3.1","category":"Réseau","check":"ipv4_forwarding","name":"Routage IP (Forwarding)","finding":"IP forwarding activé","severity":"HIGH","recommendation":"La désactivation du forwarding IP empêche le système de router le trafic entre les interfaces, limitant les mouvements latéraux. Action : Ajoutez 'net.ipv4.ip_forward = 0' dans /etc/sysctl.conf et appliquez avec 'sysctl -p'."},
            {"id":"4.1","category":"SSH","check":"ssh_root_login","name":"Accès SSH Root","finding":"Connexion SSH root autorisée","severity":"CRITICAL","recommendation":"Désactiver l'accès root par SSH réduit considérablement le risque d'attaques par force brute sur le compte privilégié. Action : Modifiez /etc/ssh/sshd_config pour inclure 'PermitRootLogin no', puis relancez : 'systemctl reload sshd'."},
            {"id":"4.2","category":"SSH","check":"ssh_protocol_2","name":"Protocole SSH","finding":"Protocole SSH obsolète détecté","severity":"CRITICAL","recommendation":"Le protocole SSH-1 présente des failles de conception majeures. Action : Assurez-vous que seule la ligne 'Protocol 2' est présente dans /etc/ssh/sshd_config (note: par défaut sur les systèmes modernes)."},
            {"id":"4.3","category":"SSH","check":"ssh_password_auth","name":"Authentification SSH","finding":"Authentification par mot de passe SSH par défaut activée","severity":"HIGH","recommendation":"Privilégiez l'authentification par clé SSH, plus sécurisée que les mots de passe. Action : Définissez 'PasswordAuthentication no' dans /etc/ssh/sshd_config une fois vos clés configurées."},
            {"id":"4.4","category":"SSH","check":"ssh_max_auth_tries","name":"Tentatives SSH","finding":"Nombre excessif de tentatives SSH autorisé","severity":"MEDIUM","recommendation":"Limiter les tentatives de connexion freine les attaques automatisées. Action : Définissez 'MaxAuthTries 4' dans /etc/ssh/sshd_config pour déconnecter après 4 tentatives infructueuses."},
            {"id":"5.1","category":"Authentification","check":"password_complexity","name":"Complexité des mots de passe","finding":"Politique de complexité des mots de passe insuffisante","severity":"HIGH","recommendation":"Appliquez une politique de mots de passe robustes (majuscules, chiffres, symboles). Action : Installez libpam-pwquality et configurez /etc/pam.d/common-password avec 'retry=3 minlen=14 ucredit=-1 lcredit=-1 dcredit=-1 ocredit=-1'."},
            {"id":"5.2","category":"Authentification","check":"password_max_age","name":"Expiration des mots de passe","finding":"Expiration des mots de passe non configurée","severity":"MEDIUM","recommendation":"Forcer le changement de mot de passe limite la durée d'utilisation d'identifiants compromis. Action : Définissez 'PASS_MAX_DAYS 90' dans /etc/login.defs et forcez-le pour les utilisateurs avec 'chage --maxdays 90 <user>'."},
            {"id":"6.1","category":"Audit","check":"audit_enabled","name":"Audit Système","finding":"Service d'audit système (auditd) non activé","severity":"HIGH","recommendation":"L'audit système permet de tracer les événements de sécurité critiques. Action : Installez auditd (apt install auditd), lancez le service avec 'systemctl enable --now auditd' et chargez des règles (ex: CIS rules)."},
            {"id":"7.1","category":"Noyau","check":"aslr_enabled","name":"Protection ASLR","finding":"ASLR désactivé au niveau du noyau","severity":"HIGH","recommendation":"L'ASLR rend l'exploitation de failles de mémoire beaucoup plus difficile. Action : Définissez 'kernel.randomize_va_space = 2' dans /etc/sysctl.d/99-sysctl.conf et appliquez avec 'sysctl -p'."},
        ]
    },
    "network": {
        "name": "Audit de Sécurité Réseau",
        "keywords": ["firewall","iptables","nftables","acl","permit","deny","interface","route","vlan","nat","dmz","vpn","tls","ssl","snmp","bgp","ospf","access-list","ip access","firewalld","ufw","pf ","packet filter"],
        "rules": [
            {"id":"N1.1","category":"Pare-feu","check":"firewall_enabled","name":"État du Pare-feu","finding":"Pare-feu système non activé","severity":"CRITICAL","recommendation":"Un pare-feu est la première ligne de défense contre les intrusions réseau. Action : Installez et activez un pare-feu (ex: 'ufw enable' sur Ubuntu ou 'systemctl enable --now firewalld' sur RHEL)."},
            {"id":"N1.2","category":"Pare-feu","check":"default_deny","name":"Politique par défaut","finding":"Politique par défaut autorisant tout le trafic (ACCEPT)","severity":"CRITICAL","recommendation":"Bloquer tout trafic entrant non autorisé par défaut. Action : Configurez la politique par défaut à DROP (ex: 'ufw default deny incoming' ou 'iptables -P INPUT DROP')."},
            {"id":"N2.1","category":"Ports","check":"close_unused_ports","name":"Ports Réseau","finding":"Ports réseau inutiles ou non sécurisés ouverts","severity":"HIGH","recommendation":"Chaque port ouvert est un point d'entrée potentiel. Action : Identifiez les ports ouverts avec 'ss -tulnp' et fermez les services inutiles ou bloquez les ports via le pare-feu."},
            {"id":"N3.1","category":"Chiffrement","check":"tls_encryption","name":"Chiffrement TLS","finding":"Chiffrement TLS obsolète ou absent","severity":"HIGH","recommendation":"Les protocoles TLS obsolètes (1.0, 1.1) sont vulnérables. Action : Forcez l'utilisation de TLS 1.2 ou 1.3 dans vos configurations serveur (Nginx, Apache, App server)."},
            {"id":"N4.1","category":"SNMP","check":"snmp_v3","name":"Protocole SNMP","finding":"Protocole SNMP non sécurisé (v1/v2) actif","severity":"HIGH","recommendation":"SNMP v1/v2 transmet les communautés en clair. Action : Passez à SNMPv3 pour l'authentification et le chiffrement, ou désactivez-le avec 'systemctl disable snmpd'."},
            {"id":"N5.1","category":"Accès","check":"mgmt_acl","name":"ACL Management","finding":"Interfaces d'administration non restreintes par ACL","severity":"CRITICAL","recommendation":"L'accès à l'administration doit être restreint aux réseaux de confiance. Action : Appliquez des listes de contrôle d'accès (ACL) ou des règles de pare-feu pour limiter les IPs sources autorisées sur les ports d'administration."},
            {"id":"N6.1","category":"Journalisation","check":"logging_enabled","name":"Centralisation des Logs","finding":"Journalisation réseau centralisée non configurée","severity":"MEDIUM","recommendation":"La visibilité sur le trafic réseau est cruciale pour l'analyse d'incidents. Action : Activez le logging réseau et configurez un export vers un serveur Syslog centralisé."},
        ]
    },
    "database": {
        "name": "Audit de Sécurité Base de Données",
        "keywords": ["mysql","postgresql","mongo","redis","oracle","mssql","bind-address","max_connections","ssl_ca","require_ssl","pg_hba","listen_addresses","auth","password","innodb_encrypt","log_bin","audit_log","skip-networking"],
        "rules": [
            {"id":"D1.1","category":"Authentification","check":"strong_passwords","name":"Complexité Mots de Passe DB","finding":"Politique de complexité des mots de passe DB inexistante","severity":"CRITICAL","recommendation":"Les mots de passe faibles facilitent l'accès non autorisé aux données sensibles. Action : Imposez une longueur minimale et une complexité accrue via les plugins de politique de mot de passe de votre SGBD."},
            {"id":"D1.2","category":"Authentification","check":"default_accounts","name":"Comptes par Défaut","finding":"Comptes par défaut ou anonymes toujours actifs","severity":"CRITICAL","recommendation":"Les attaquants testent toujours les identifiants d'usine. Action : Supprimez les comptes comme 'test' ou 'anonymous' et changez immédiatement le mot de passe de 'root' ou 'postgres'."},
            {"id":"D2.1","category":"Contrôle d'accès","check":"least_privilege","name":"Gestion des Privilèges","finding":"Privilèges utilisateurs excessifs (non limités)","severity":"HIGH","recommendation":"Chaque utilisateur/application ne doit avoir accès qu'aux données strictement nécessaires. Action : Révisez vos privilèges avec 'REVOKE ALL' puis accordez uniquement les permissions 'SELECT, INSERT, UPDATE' requises."},
            {"id":"D2.2","category":"Contrôle d'accès","check":"bind_address","name":"Exposition Réseau DB","finding":"Base de données accessible depuis toutes les interfaces (0.0.0.0)","severity":"CRITICAL","recommendation":"Empêchez l'exposition directe de la base de données sur internet. Action : Configurez 'bind-address = 127.0.0.1' (MySQL) ou 'listen_addresses = \"localhost\"' (PostgreSQL) si l'accès à distance n'est pas requis."},
            {"id":"D3.1","category":"Chiffrement","check":"data_encryption","name":"Chiffrement des Données","finding":"Chiffrement des données au repos ou en transit non détecté","severity":"CRITICAL","recommendation":"La protection des données doit s'appliquer au repos et lors du transfert. Action : Activez le chiffrement TLS/SSL pour les connexions et utilisez TDE (Transparent Data Encryption) pour les fichiers de données si disponible."},
            {"id":"D4.1","category":"Audit","check":"audit_logging","name":"Audit des Requêtes","finding":"Audit des requêtes SQL non activé","severity":"HIGH","recommendation":"Tracez qui a accédé à quelles données et quand. Action : Activez les journaux d'audit (ex: 'pgaudit' pour Postgres ou le plugin 'audit_log' pour MySQL/MariaDB)."},
            {"id":"D5.1","category":"Réseau","check":"skip_networking","name":"Accès Réseau Restreint","finding":"Accès réseau TCP/IP ouvert sans nécessité","severity":"HIGH","recommendation":"Désactivez complètement les sockets TCP/IP si seul l'accès local par socket Unix est nécessaire. Action : Ajoutez 'skip-networking' dans votre fichier my.cnf."},
        ]
    },
    "web": {
        "name": "Audit de Sécurité Serveur Web",
        "keywords": ["nginx","apache","httpd","server_tokens","servertokens","ssl_protocols","ssl_ciphers","hsts","x-frame-options","content-security-policy","x-content-type","keepalive","worker_processes","virtualhost"],
        "rules": [
            {"id":"W1.1","category":"TLS","check":"ssl_protocols","name":"Protocoles SSL/TLS","finding":"Protocoles de chiffrement obsolètes activés (SSLv3, TLS 1.0/1.1)","severity":"CRITICAL","recommendation":"Les anciens protocoles SSL/TLS sont cassés (BEAST, POODLE, etc.). Action : Forcez l'utilisation de 'TLSv1.2 TLSv1.3' dans votre bloc server : 'ssl_protocols TLSv1.2 TLSv1.3;'."},
            {"id":"W1.2","category":"TLS","check":"ssl_ciphers","name":"Suites de Chiffrement","finding":"Suites de chiffrement faibles détectées","severity":"HIGH","recommendation":"Certains algorithmes de chiffrement sont faibles. Action : Configurez une liste de ciphers robuste (ex: 'ssl_ciphers HIGH:!aNULL:!MD5;') et préférez les algorithmes à courbe elliptique (ECDHE)."},
            {"id":"W2.1","category":"En-têtes","check":"server_tokens","name":"Masquage de Version","finding":"Informations sur la version du serveur exposées","severity":"MEDIUM","recommendation":"Le masquage de la version empêche la reconnaissance facile des vulnérabilités connues du logiciel. Action : Dans Nginx, définissez 'server_tokens off;'. Dans Apache, 'ServerTokens Prod' et 'ServerSignature Off'."},
            {"id":"W2.2","category":"En-têtes","check":"hsts","name":"Sécurité HSTS","finding":"En-tête de sécurité HSTS manquant","severity":"HIGH","recommendation":"Le HSTS force les navigateurs à n'utiliser que des connexions HTTPS sécurisées. Action : Ajoutez l'en-tête : 'add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;'."},
            {"id":"W3.1","category":"Accès","check":"directory_listing","name":"Exploration de Répertoires","finding":"Listage automatique des répertoires (autoindex) activé","severity":"MEDIUM","recommendation":"L'exposition des fichiers facilite l'exploration du serveur par un attaquant. Action : Désactivez le listage des fichiers avec 'autoindex off;' (Nginx) ou 'Options -Indexes' (Apache)."},
        ]
    },
    "container": {
        "name": "Audit de Sécurité Conteneurs / Docker",
        "keywords": ["dockerfile","docker-compose","image:","from ","run ","expose","user ","privileged","cap_add","volumes:","environment:","secrets:","healthcheck","readonly"],
        "rules": [
            {"id":"C1.1","category":"Image","check":"non_root_user","name":"Utilisateur Privilégié","finding":"Conteneur s'exécutant avec les privilèges 'root'","severity":"CRITICAL","recommendation":"Une compromission de conteneur en root peut faciliter une évasion vers l'hôte. Action : Créez un utilisateur système dans votre Dockerfile et activez-le avec l'instruction 'USER <username>'."},
            {"id":"C1.2","category":"Image","check":"no_privileged","name":"Mode Privilégié","finding":"Mode 'privilégié' (privileged) activé","severity":"CRITICAL","recommendation":"Le mode privilégié accorde presque toutes les capacités de l'hôte au conteneur. Action : Supprimez 'privileged: true' de votre fichier compose ou n'utilisez pas le flag '--privileged' au lancement."},
            {"id":"C2.1","category":"Secrets","check":"no_env_secrets","name":"Gestion des Secrets","finding":"Secrets (passwords/keys) exposés en clair dans les variables d'environnement","severity":"CRITICAL","recommendation":"Les variables d'environnement sont visibles via 'docker inspect'. Action : Utilisez des mécanismes de gestion de secrets sécurisés comme Docker Secrets, Kubernetes Secrets ou HashiCorp Vault."},
            {"id":"C3.1","category":"Réseau","check":"no_host_network","name":"Isolation Réseau","finding":"Mode réseau 'host' activé (isolation supprimée)","severity":"HIGH","recommendation":"Le mode host désactive l'isolation réseau du conteneur. Action : Utilisez les réseaux de pont (bridge) par défaut et exposez uniquement les ports nécessaires via 'ports:'."},
            {"id":"C4.1","category":"Système de fichiers","check":"readonly_rootfs","name":"Protection Système de Fichiers","finding":"Filesystem racine monté en écriture","severity":"MEDIUM","recommendation":"Empêcher l'écriture sur le filesystem limite la persistance des malwares. Action : Lancez vos conteneurs avec 'read_only: true' dans docker-compose ou '--read-only' avec 'docker run'."},
        ]
    }
}

def detect_config_type(filename: str, content: str) -> str:
    """
    Détecte le type de configuration.
    Retourne des types précis qui correspondent aux fichiers YAML disponibles :
      ssh, mysql, postgresql, linux, network, web, container
    Le type 'database' générique est mappé vers mysql ou postgresql selon le contenu.
    """
    filename_lower = filename.lower()
    content_lower  = content.lower()

    # ── Détection prioritaire par nom de fichier ──────────────────────────────
    # SSH
    if any(h in filename_lower for h in ["sshd_config", "ssh_config"]):
        return "ssh"
    # MySQL / MariaDB
    if any(h in filename_lower for h in ["my.cnf", "mysql", "mariadb", "mysqld"]):
        return "mysql"
    # PostgreSQL
    if any(h in filename_lower for h in ["postgresql.conf", "pg_hba.conf", "pg_ident", "postgres"]):
        return "postgresql"
    # Nginx / Apache → web
    if any(h in filename_lower for h in ["nginx", "apache", "httpd", ".htaccess", "web.config", "vhost"]):
        return "web"
    # Docker / Conteneur
    if any(h in filename_lower for h in ["dockerfile", "docker-compose", "compose"]):
        return "container"
    # Réseau
    if any(h in filename_lower for h in ["iptables", "nftables", "firewalld", "ufw", "pf.conf", "acl", "cisco"]):
        return "network"

    # ── Détection par contenu avec scoring ────────────────────────────────────
    scores = {t: 0 for t in ["ssh","mysql","postgresql","linux","network","web","container"]}

    # Mots-clés forts par type
    keywords_map = {
        "ssh":        ["permitrootlogin","passwordauthentication","pubkeyauthentication",
                       "authorizedkeysfile","maxauthtries","clientaliveinterval",
                       "x11forwarding","usepam","subsystem sftp"],
        "mysql":      ["[mysqld]","[client]","[mysql]","innodb","bind-address",
                       "max_connections","skip-networking","log_bin","my.cnf",
                       "validate_password","secure_file_priv","datadir"],
        "postgresql": ["listen_addresses","pg_hba","postgresql","max_connections",
                       "ssl = on","log_connections","password_encryption","scram-sha",
                       "wal_level","archive_mode","statement_timeout"],
        "linux":      ["pass_max_days","pass_min_days","umask","auditd","selinux",
                       "apparmor","sysctl","net.ipv4","kernel.randomize",
                       "pam_pwquality","login.defs","fstab","nodev","nosuid"],
        "network":    ["iptables","nftables","-a input","-a output","-a forward",
                       "ufw","firewalld","access-list","acl","permit","deny",
                       "interface","route","vlan","nat","snmp"],
        "web":        ["server_tokens","ssl_protocols","ssl_ciphers","server_name",
                       "ssl_certificate","add_header","autoindex","location /",
                       "virtualhost","loadmodule","servertokens","strict-transport"],
        "container":  ["from ","run ","expose","healthcheck","entrypoint","cmd ",
                       "privileged: true","network_mode","read_only","cap_add",
                       "volumes:","environment:","image:"],
    }

    for cfg_type, kws in keywords_map.items():
        for kw in kws:
            if kw in content_lower:
                scores[cfg_type] += 1

    # Patterns regex forts (poids 3)
    strong_patterns = {
        "ssh":        [r"^Port\s+\d+", r"PermitRootLogin\s+(yes|no|prohibit)",
                       r"PasswordAuthentication\s+(yes|no)"],
        "mysql":      [r"\[mysqld\]", r"bind[-_]address\s*=", r"innodb_\w+\s*="],
        "postgresql": [r"listen_addresses\s*=", r"ssl\s*=\s*(on|off)",
                       r"password_encryption\s*="],
        "linux":      [r"PASS_MAX_DAYS\s+\d+", r"kernel\.randomize_va_space\s*=\s*2",
                       r"net\.ipv4\.\w+\s*="],
        "network":    [r"-[AI]\s+(INPUT|OUTPUT|FORWARD)", r"ip\s+access-list",
                       r"interface\s+\w+/\d"],
        "web":        [r"ssl_protocols\s+TLS", r"server_tokens\s+(off|on)",
                       r"<VirtualHost\s"],
        "container":  [r"^FROM\s+\w+", r"^RUN\s+", r"^USER\s+\w+"],
    }

    for cfg_type, patterns in strong_patterns.items():
        for pat in patterns:
            if re.search(pat, content, re.IGNORECASE | re.MULTILINE):
                scores[cfg_type] += 3

    best = max(scores, key=lambda k: scores[k])
    if scores[best] > 0:
        return best

    # ── Fallback : types génériques de l'ancien système ──────────────────────
    # "linux" comme type par défaut pour les fichiers système inconnus
    return "linux"

def mask_sensitive_data(content: str) -> str:
    patterns = [
        (r'(password\s*[=:]\s*)(\S+)', r'\1****'),
        (r'(passwd\s*[=:]\s*)(\S+)',   r'\1****'),
        (r'(secret\s*[=:]\s*)(\S+)',   r'\1****'),
        (r'(api[_-]?key\s*[=:]\s*)(\S+)', r'\1****'),
        (r'(token\s*[=:]\s*)(\S+)',    r'\1****'),
        (r'(private[_-]?key\s*[=:]\s*)(\S+)', r'\1****'),
        (r'(aws[_-]?secret\s*[=:]\s*)(\S+)', r'\1****'),
    ]
    masked = content
    for pattern, replacement in patterns:
        masked = re.sub(pattern, replacement, masked, flags=re.IGNORECASE)
    return masked

def analyze_rule(content: str, rule: dict, config_type: str) -> tuple:
    c = content.lower()
    checks = {
        "ssh_root_login":        (lambda: "permitrootlogin no" in c and "permitrootlogin yes" not in c,       "Vérification de 'PermitRootLogin no'"),
        "ssh_protocol_2":        (lambda: "protocol 2" in c,                                                 "Vérification du protocole SSH 2"),
        "ssh_password_auth":     (lambda: "passwordauthentication no" in c,                                  "Vérification de 'PasswordAuthentication no'"),
        "ssh_max_auth_tries":    (lambda: bool(re.search(r'maxauthtries\s+[1-4]\b', c)),                     "Vérification de MaxAuthTries ≤ 4"),
        "ipv4_forwarding":       (lambda: bool(re.search(r'ip_forward\s*=\s*0', c)),                         "Vérification de 'ip_forward = 0'"),
        "password_max_age":      (lambda: bool(re.search(r'pass_max_days\s+\d+', c)),                        "Vérification de PASS_MAX_DAYS"),
        "password_complexity":   (lambda: "pam_pwquality" in c or "pam_cracklib" in c or "minlen" in c,         "Recherche de configuration PAM"),
        "audit_enabled":         (lambda: "auditd" in c or "audit" in c,                                     "Vérification de auditd"),
        "aslr_enabled":          (lambda: bool(re.search(r'randomize_va_space\s*=\s*2', c)),                 "Vérification de randomize_va_space=2"),
        "separate_tmp_partition":(lambda: "/tmp" in c,                                                       "Recherche de montage /tmp"),
        "nodev_tmp":             (lambda: "nodev" in c,                                                      "Vérification de l'option nodev"),
        "disable_unused_services":(lambda: not ("telnet" in c or "rsh" in c or "rlogin" in c),                 "Vérification absence services dangereux"),
        "firewall_enabled":      (lambda: any(k in c for k in ["ufw enable", "firewalld", "iptables -p", "nft list"]), "Vérification activation pare-feu"),
        "default_deny":          (lambda: bool(re.search(r'policy\s+(drop|deny)', c)),                      "Recherche de politique DROP/DENY par défaut"),
        "close_unused_ports":    (lambda: bool(re.search(r'-(a|i)\s+(input|forward).*(drop|deny|reject)', c)), "Vérification filtrage des ports"),
        "tls_encryption":        (lambda: "tls" in c or "ssl" in c,                                          "Vérification TLS/SSL"),
        "snmp_v3":               (lambda: "snmpv3" in c or "snmp" not in c,                                  "Vérification SNMPv3"),
        "mgmt_acl":              (lambda: "acl" in c or "access-list" in c or "permit" in c,                 "Vérification ACL de management"),
        "logging_enabled":       (lambda: "log" in c or "syslog" in c,                                       "Vérification journalisation"),
        "strong_passwords":      (lambda: "password" in c and ("policy" in c or "complexity" in c or "validate_password" in c), "Vérification politique mdp"),
        "default_accounts":      (lambda: "anonymous" not in c,                                              "Vérification absence comptes anonymes"),
        "least_privilege":       (lambda: "grant" in c or "privilege" in c or "role" in c,                   "Vérification architecture privilèges"),
        "bind_address":          (lambda: bool(re.search(r'bind.address\s*=\s*(127\.0\.0\.1|localhost)', c)), "Vérification bind-address restreint"),
        "data_encryption":       (lambda: "encrypt" in c or "ssl" in c or "tls" in c,                        "Vérification chiffrement"),
        "audit_logging":         (lambda: "audit" in c or "log" in c,                                        "Vérification d'audit logging"),
        "skip_networking":       (lambda: "skip-networking" in c or bool(re.search(r'bind.address\s*=\s*127', c)), "Vérification restriction locale"),
        "ssl_protocols":         (lambda: bool(re.search(r'ssl_protocols\s+.*tls(1\.2|1\.3)', c)) or bool(re.search(r'sslprotocol\s+.*tls(1\.2|1\.3)', c)), "Vérification protocoles TLS modernes"),
        "ssl_ciphers":           (lambda: "ssl_ciphers" in c or "sslciphersuite" in c,                       "Vérification configuration ciphers"),
        "server_tokens":         (lambda: "server_tokens off" in c or "servertokens prod" in c,                 "Vérification masquage version"),
        "hsts":                  (lambda: "strict-transport-security" in c or "add_header strict" in c,         "Vérification HSTS"),
        "directory_listing":     (lambda: "autoindex off" in c or "options -indexes" in c,                   "Vérification désactivation listage"),
        "non_root_user":         (lambda: bool(re.search(r'^user\s+(?!root)\w+', c, re.MULTILINE)),          "Vérification USER non-root"),
        "no_privileged":         (lambda: "privileged: true" not in c,                                       "Vérification absence mode privilégié"),
        "no_env_secrets":        (lambda: not bool(re.search(r'(password|secret|api.key|token)\s*=\s*\S+', c, re.IGNORECASE)), "Vérification absence secrets en clair"),
        "no_host_network":       (lambda: "network_mode: host" not in c,                                     "Vérification absence mode host"),
        "readonly_rootfs":       (lambda: "read_only: true" in c or "readonly" in c,                         "Vérification filesystem lecture seule"),
    }
    check_fn, evidence = checks.get(rule["check"], (lambda: False, "Vérification générique"))
    try:
        return check_fn(), evidence
    except Exception:
        return False, "Erreur lors de la vérification"

def analyze_configuration(config_type: str, content: str) -> list:
    """
    Analyse principale :
    1. Essaie les règles YAML (priorité) via _yaml_engine
    2. Si aucune règle YAML disponible → fallback sur SECURITY_BENCHMARKS Python
    """
    # ── Étape 1 : règles YAML ─────────────────────────────────────────────────
    if _yaml_engine.has_rules(config_type):
        # Utiliser le parseur avancé pour extraire les directives
        parser = create_parser(config_type, content)
        parsed_data = parser.parse()
        results = analyze_yaml_rules(config_type, content, parsed_data)
        print(f"[ANALYZE] {config_type} → {len(results)} règles YAML appliquées")
        return results

    # ── Étape 2 : fallback règles Python intégrées ────────────────────────────
    if config_type not in SECURITY_BENCHMARKS:
        print(f"[ANALYZE] {config_type} → aucune règle disponible")
        return []
    results = []
    for rule in SECURITY_BENCHMARKS[config_type]["rules"]:
        is_compliant, evidence = analyze_rule(content, rule, config_type)
        results.append({
            "rule_id": rule["id"], "category": rule["category"],
            "name": rule["name"], "finding": rule["finding"],
            "compliant": is_compliant, "evidence": evidence,
            "severity": rule["severity"],
            "recommendation": rule["recommendation"] if not is_compliant else "✓ Configuration conforme",
            "fix_command": rule.get("fix_command", ""),
            "benchmark": "", "cis_id": "", "nist_id": "", "owasp_id": "",
            "source": "",
        })
    print(f"[ANALYZE] {config_type} → {len(results)} règles intégrées appliquées (fallback)")
    return results

def build_analysis_response(filename, filepath, detected_type, results):
    """Construit la réponse d'analyse standard."""
    total     = len(results)
    compliant = sum(1 for r in results if r['compliant'])
    score     = round((compliant / total) * 100, 1) if total > 0 else 0
    sev_bd    = {s: sum(1 for r in results if not r['compliant'] and r['severity'] == s) for s in ["CRITICAL","HIGH","MEDIUM","LOW"]}
    summary   = {"total_rules": total, "compliant": compliant, "non_compliant": total - compliant, "compliance_score": score, "severity_breakdown": sev_bd}
    # Nom du benchmark : YAML en priorité, sinon SECURITY_BENCHMARKS, sinon type
    yaml_rules = _yaml_engine.get_rules(detected_type)
    if yaml_rules:
        benchmarks_applied = list(set(r.get('benchmark', '') for r in yaml_rules if r.get('benchmark')))
        bench_name = ', '.join(benchmarks_applied) if benchmarks_applied else detected_type.upper()
    else:
        bench_name = SECURITY_BENCHMARKS.get(detected_type, {}).get("name", detected_type.upper())
    return {
        "timestamp":        datetime.now().isoformat(),
        "filename":         filename,
        "filepath":         filepath,
        "detected_type":    detected_type,
        "benchmark":        bench_name,
        "compliance_score": score,
        "total_rules":      total,
        "severity_breakdown": sev_bd,
        "summary":          summary,
        "results":          results,
    }

def build_pdf(analysis_data: dict) -> bytes:
    """Génère le PDF et retourne les bytes."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4,
                            leftMargin=0.75*inch, rightMargin=0.75*inch,
                            topMargin=0.75*inch, bottomMargin=0.75*inch)
    story  = []
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle('T', parent=styles['Heading1'], fontSize=20,
                                 textColor=colors.HexColor('#1a1a2e'), spaceAfter=20, alignment=TA_CENTER)
    h2 = ParagraphStyle('H2', parent=styles['Heading2'], fontSize=13,
                        textColor=colors.HexColor('#16213e'), spaceAfter=8, spaceBefore=12)
    story.append(Paragraph("RAPPORT D'AUDIT DE CONFIGURATION", title_style))
    story.append(Spacer(1, 0.1*inch))
    summary = analysis_data.get('summary', {})
    
    # Mappage des types pour l'affichage
    type_map = {
        "linux": "LINUX / UNIX",
        "network": "RÉSEAU",
        "database": "BASE DE DONNÉES",
        "web": "SERVEUR WEB",
        "container": "CONTENEUR / DOCKER"
    }
    detected_type = analysis_data.get('detected_type', 'inconnu')
    display_type = type_map.get(detected_type, detected_type.upper())

    # Styles pour les cellules de tableau (permet le wrapping)
    cell_style_9 = ParagraphStyle('Cell9', parent=styles['Normal'], fontSize=9, leading=11)
    cell_style_8 = ParagraphStyle('Cell8', parent=styles['Normal'], fontSize=8, leading=10)

    info_data = [
        ['Date:', datetime.now().strftime('%d/%m/%Y %H:%M')],
        ['Fichier:', Paragraph(analysis_data.get('filename', 'N/A'), cell_style_9)],
        ['Type détecté:', display_type],
        ['Référentiel:', Paragraph(analysis_data.get('benchmark', 'N/A'), cell_style_9)],
        ['Score de conformité:', str(summary.get('compliance_score', 0)) + '%'],
        ['Règles vérifiées:', str(summary.get('total_rules', 0))],
        ['Conformes:', str(summary.get('compliant', 0))],
        ['Non conformes:', str(summary.get('non_compliant', 0))],
    ]
    story.append(Paragraph("Informations Générales", h2))
    t = Table(info_data, colWidths=[1.8*inch, 4.2*inch]) # Ajustement léger des largeurs
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(0,-1),colors.HexColor('#e8eaf6')),('FONTNAME',(0,0),(0,-1),'Helvetica-Bold'),('FONTSIZE',(0,0),(-1,-1),9),('BOTTOMPADDING',(0,0),(-1,-1),6),('GRID',(0,0),(-1,-1),0.5,colors.grey),('VALIGN',(0,0),(-1,-1),'TOP')]))
    story.append(t); story.append(Spacer(1, 0.2*inch))
    
    sev_data   = summary.get('severity_breakdown', {})
    # labels français pour les sévérités
    sev_labels = {"CRITICAL": "CRITIQUE", "HIGH": "ÉLEVÉ", "MEDIUM": "MOYEN", "LOW": "FAIBLE"}
    sev_colors = {"CRITICAL": colors.HexColor('#e74c3c'), "HIGH": colors.HexColor('#e67e22'), "MEDIUM": colors.HexColor('#f39c12'), "LOW": colors.HexColor('#27ae60')}
    
    story.append(Paragraph("Répartition par Niveau de Sévérité", h2))
    sev_table_data = [['Niveau', 'Problèmes détectés']]
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        sev_table_data.append([sev_labels[sev], str(sev_data.get(sev, 0))])
    
    sev_t = Table(sev_table_data, colWidths=[2.5*inch, 2.5*inch])
    row_styles = [('BACKGROUND',(0,0),(-1,0),colors.HexColor('#34495e')),('TEXTCOLOR',(0,0),(-1,0),colors.white),('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),('ALIGN',(0,0),(-1,-1),'CENTER'),('FONTSIZE',(0,0),(-1,-1),9),('GRID',(0,0),(-1,-1),0.5,colors.grey),('BOTTOMPADDING',(0,0),(-1,-1),6)]
    for i, sev in enumerate(["CRITICAL","HIGH","MEDIUM","LOW"], start=1):
        if sev_data.get(sev, 0) > 0:
            row_styles += [('TEXTCOLOR',(0,i),(0,i),sev_colors[sev]),('FONTNAME',(0,i),(0,i),'Helvetica-Bold')]
    sev_t.setStyle(TableStyle(row_styles)); story.append(sev_t)
    
    story.append(PageBreak())
    story.append(Paragraph("Détail des Non-Conformités", h2))

    sev_order_pdf = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    non_compliant_all = [r for r in analysis_data.get('results', []) if not r.get('compliant', False)]

    if non_compliant_all:
        # Regrouper par sévérité
        for sev_group in sev_order_pdf:
            group_items = [r for r in non_compliant_all if r.get('severity') == sev_group]
            if not group_items:
                continue

            # En-tête de groupe sévérité
            sev_header_style = ParagraphStyle(
                f'SevHdr{sev_group}',
                parent=styles['Normal'],
                fontSize=10, fontName='Helvetica-Bold',
                textColor=sev_colors.get(sev_group, colors.black),
                spaceBefore=14, spaceAfter=6,
                leftIndent=0,
            )
            story.append(Paragraph(f"▶ Niveau {sev_labels.get(sev_group, sev_group)} — {len(group_items)} non-conformité(s)", sev_header_style))

            for idx, issue in enumerate(group_items, 1):
                sev = issue.get('severity', 'LOW')

                # Titre de la non-conformité
                # finding = résultat réel de l'analyse (anomalie détectée)
                finding_text = issue.get('finding') or issue.get('name', '')
                rule_name    = issue.get('name', '')
                # Titre = finding (ce qui a été détecté) + nom règle en sous-titre
                story.append(Paragraph(f"<b>{idx}. {finding_text}</b>", styles['Normal']))
                if rule_name and rule_name != finding_text:
                    sub_style = ParagraphStyle('SubRule', parent=styles['Normal'],
                                               fontSize=7, fontName='Helvetica-Oblique',
                                               textColor=colors.HexColor('#777777'), spaceAfter=2)
                    story.append(Paragraph(f"Règle : {rule_name}", sub_style))

                # Recommandation enrichie — peut être longue, on la met dans une cellule qui wrap
                reco_text = issue.get('recommendation', '')
                fix_cmd   = issue.get('fix_command', '')
                source    = issue.get('source', '')

                # Si pas de source dans le résultat, construire depuis les champs
                if not source:
                    src_parts = []
                    if issue.get('benchmark'): src_parts.append(issue['benchmark'])
                    if issue.get('cis_id'):    src_parts.append(f"CIS {issue['cis_id']}")
                    if issue.get('nist_id'):   src_parts.append(f"NIST {issue['nist_id']}")
                    if issue.get('owasp_id'):  src_parts.append(f"OWASP {issue['owasp_id']}")
                    source = ' | '.join(src_parts) if src_parts else '—'

                cell_reco  = ParagraphStyle('CellReco',  parent=styles['Normal'], fontSize=8, leading=11)
                cell_fix   = ParagraphStyle('CellFix',   parent=styles['Normal'], fontSize=7, leading=9,
                                             fontName='Courier', textColor=colors.HexColor('#1a1a2e'))
                cell_src   = ParagraphStyle('CellSrc',   parent=styles['Normal'], fontSize=7, leading=9,
                                             textColor=colors.HexColor('#555555'), fontName='Helvetica-Oblique')

                dt_data = [
                    ['ID Règle:',       issue.get('rule_id', '—')],
                    ['Catégorie:',      Paragraph(issue.get('category', '—'), cell_reco)],
                    ['Sévérité:',       sev_labels.get(sev, sev)],
                    ['Source:',         Paragraph(source, cell_src)],
                    ['Recommandation:', Paragraph(reco_text, cell_reco)],
                ]
                if fix_cmd:
                    fix_display = fix_cmd.strip()[:400] + ('…' if len(fix_cmd) > 400 else '')
                    dt_data.append(['Correction:', Paragraph(fix_display, cell_fix)])

                dt = Table(dt_data, colWidths=[1.5*inch, 5*inch])

                row_bg_color = colors.HexColor('#fff8f8') if sev in ('CRITICAL','HIGH') else colors.HexColor('#f8f9fa')
                sev_text_color = sev_colors.get(sev, colors.black)

                dt_style = [
                    ('BACKGROUND',  (0, 0), (0, -1), colors.HexColor('#f0f0f8')),
                    ('BACKGROUND',  (1, 0), (1, -1), row_bg_color),
                    ('FONTNAME',    (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE',    (0, 0), (-1, -1), 8),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
                    ('TOPPADDING',  (0, 0), (-1, -1), 4),
                    ('GRID',        (0, 0), (-1, -1), 0.3, colors.HexColor('#cccccc')),
                    ('VALIGN',      (0, 0), (-1, -1), 'TOP'),
                    # Sévérité colorée
                    ('TEXTCOLOR',   (1, 2), (1, 2), sev_text_color),
                    ('FONTNAME',    (1, 2), (1, 2), 'Helvetica-Bold'),
                    # Source en italique gris
                    ('TEXTCOLOR',   (1, 3), (1, 3), colors.HexColor('#555555')),
                    # Bordure gauche colorée selon sévérité
                    ('LINEWIDTH',   (0, 0), (0, -1), 2),
                    ('LINECOLOR',   (0, 0), (0, -1), sev_text_color),
                ]
                dt.setStyle(TableStyle(dt_style))
                story.append(Spacer(1, 0.05*inch))
                story.append(dt)
                story.append(Spacer(1, 0.12*inch))
    else:
        ok_style = ParagraphStyle('OK', parent=styles['Normal'], fontSize=10,
                                   textColor=colors.HexColor('#27ae60'), spaceBefore=10)
        story.append(Paragraph("✓ Aucune non-conformité détectée. Configuration entièrement conforme.", ok_style))

    doc.build(story)
    return buffer.getvalue()

# ══════════════════════════════════════════════════════════════════════════════
# ─── API ROUTES ───────────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════

# ── Auth ──────────────────────────────────────────────────────────────────────
@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.json or {}
    username = (data.get('username') or '').strip()
    email    = (data.get('email')    or '').strip()
    password =  data.get('password', '')
    if not username or not email or not password:
        return jsonify({'error': 'username, email et password requis'}), 400
    if len(password) < 8:
        return jsonify({'error': 'Mot de passe trop court (min 8 caractères)'}), 400
    db = get_db()
    if not db:
        return jsonify({'error': 'Base de données indisponible'}), 503
    try:
        cur = db.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT id FROM users WHERE username=%s OR email=%s", (username, email))
        if cur.fetchone():
            return jsonify({'error': 'Nom d\'utilisateur ou email déjà utilisé'}), 409
        cur.execute("""
            INSERT INTO users (username, email, password_hash, role)
            VALUES (%s, %s, %s, 'analyst') RETURNING id, username, email, role, created_at
        """, (username, email, hash_password(password)))
        user = dict(cur.fetchone())
        db.commit()
        token = generate_token(user)
        return jsonify({'token': token, 'user': {k: str(v) for k, v in user.items()}}), 201
    except Exception as e:
        db.rollback()
        return jsonify({'error': str(e)}), 500

@app.route('/api/auth/login', methods=['POST'])
def login():
    data     = request.json or {}
    username = (data.get('username') or '').strip()
    password =  data.get('password', '')
    if not username or not password:
        return jsonify({'error': 'username et password requis'}), 400
    db = get_db()
    if not db:
        return jsonify({'error': 'Base de données indisponible'}), 503
    try:
        cur = db.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT * FROM users WHERE username=%s AND is_active=TRUE", (username,))
        user = cur.fetchone()
        if not user or user['password_hash'] != hash_password(password):
            return jsonify({'error': 'Identifiants invalides'}), 401
        user = dict(user)
        # Mise à jour last_login
        cur.execute("UPDATE users SET last_login=NOW() WHERE id=%s", (user['id'],))
        db.commit()
        token = generate_token(user)
        return jsonify({
            'token': token,
            'user': {'id': user['id'], 'username': user['username'], 'email': user['email'], 'role': user['role']}
        })
    except Exception as e:
        db.rollback()
        return jsonify({'error': str(e)}), 500

@app.route('/api/auth/logout', methods=['POST'])
@require_auth
def logout():
    db = get_db()
    if db:
        try:
            cur = db.cursor()
            # Récupérer le JTI du token actuel
            auth_header = request.headers.get('Authorization', '')
            token = auth_header[7:]
            payload = pyjwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            cur.execute("UPDATE user_sessions SET revoked=TRUE WHERE jti=%s", (payload.get('jti'),))
            db.commit()
        except Exception:
            db.rollback()
    return jsonify({'message': 'Déconnecté'})

@app.route('/api/auth/me', methods=['GET'])
@require_auth
def me():
    return jsonify(g.current_user)

# ── System Info ───────────────────────────────────────────────────────────────
@app.route('/api/system-info', methods=['GET'])
def system_info():
    db = get_db()
    db_status = 'connected' if db else 'disconnected'
    return jsonify({
        "os": OS_NAME, "is_windows": IS_WINDOWS,
        "platform": sys.platform, "path_separator": os.sep,
        "suggested_paths": DEFAULT_PATHS.get(OS_NAME, DEFAULT_PATHS['Linux']),
        "db_status": db_status,
        "features": {"auth": True, "history": True, "pdf_storage": True}
    })

# ── Scan ──────────────────────────────────────────────────────────────────────
@app.route('/api/scan', methods=['POST'])
@require_auth
def scan_path():
    data     = request.json or {}
    raw_path = data.get('path', '').strip()
    if not raw_path:
        return jsonify({"error": "Chemin requis"}), 400
    try:
        scan_p = Path(raw_path).expanduser().resolve()
    except Exception as e:
        return jsonify({"error": "Chemin invalide : " + str(e)}), 400
    found_files = []; seen = set()
    def is_config_file(fp: Path) -> bool:
        """Retourne True si le fichier est reconnu comme fichier de configuration."""
        name = fp.name
        stem = fp.stem
        suffix = fp.suffix.lower()
        name_lower = name.lower()
        # 1. Nom exact connu
        if name in SCAN_EXACT_NAMES or name_lower in SCAN_EXACT_NAMES:
            return True
        # 2. Extension reconnue
        if suffix in SCAN_EXTENSIONS:
            return True
        # 3. Extension .env.* (ex: .env.local, .env.production)
        if '.env.' in name_lower:
            return True
        # 4. Préfixe de nom reconnu (ex: docker-compose.override.yml)
        if name_lower.startswith(SCAN_NAME_PREFIXES):
            return True
        # 5. Fichiers sans extension dont le nom est connu (ex: sudoers, fstab)
        if suffix == '' and name in SCAN_EXACT_NAMES:
            return True
        return False

    def add_file(fp: Path):
        key = str(fp).lower() if IS_WINDOWS else str(fp)  # insensible à la casse sur Windows
        if key in seen: return
        seen.add(key)
        try:
            stat = fp.stat()
            # Ignorer les fichiers trop volumineux (> 5 MB) ou vides
            if stat.st_size == 0 or stat.st_size > 5 * 1024 * 1024:
                return
            found_files.append({
                "path":     str(fp),
                "filename": fp.name,
                "size":     stat.st_size,
                "modified": datetime.fromtimestamp(stat.st_mtime).isoformat()
            })
        except Exception:
            pass
    try:
        if scan_p.is_file():
            if is_config_file(scan_p):
                add_file(scan_p)
        elif scan_p.is_dir():
            # Parcours récursif de TOUS les fichiers, filtrage par type
            for fpath in scan_p.rglob('*'):
                if fpath.is_file() and is_config_file(fpath):
                    add_file(fpath)
        else:
            win_hint  = "Utilisez des chemins Windows ex: C:\\Users\\... ou C:/Users/..."
            unix_hint = "Utilisez des chemins Unix ex: /etc/ssh"
            return jsonify({"error": "Chemin introuvable : " + str(scan_p), "hint": "OS serveur : " + OS_NAME + ". " + (win_hint if IS_WINDOWS else unix_hint)}), 404
    except PermissionError as e:
        return jsonify({"error": "Permission refusée : " + str(e)}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    return jsonify({"path": str(scan_p), "os": OS_NAME, "files_found": len(found_files), "files": found_files})

# ── Analyze ───────────────────────────────────────────────────────────────────
@app.route('/api/analyze', methods=['POST'])
@require_auth
def analyze():
    data           = request.json or {}
    filepath       = data.get('filepath', '').strip()
    config_content = data.get('content', '')
    filename       = data.get('filename', 'inconnu')
    if filepath:
        fp_obj = Path(filepath)
        if not fp_obj.is_file():
            return jsonify({"error": "Fichier introuvable : " + filepath}), 404
        try:
            config_content = fp_obj.read_text(errors='replace', encoding='utf-8')
            filename = fp_obj.name
        except PermissionError:
            return jsonify({"error": "Permission refusée"}), 403
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    if not config_content:
        return jsonify({"error": "Contenu de configuration vide"}), 400
    safe    = mask_sensitive_data(config_content)
    det     = detect_config_type(filename, safe)
    results = analyze_configuration(det, safe)
    resp    = build_analysis_response(filename, filepath or None, det, results)
    # Sauvegarde en DB
    analysis_id = save_analysis(resp, g.current_user['id'])
    resp['analysis_id'] = analysis_id
    return jsonify(resp)

@app.route('/api/analyze/batch', methods=['POST'])
@require_auth
def analyze_batch():
    data      = request.json or {}
    filepaths = data.get('filepaths', [])
    if not filepaths:
        return jsonify({"error": "Liste de fichiers requise"}), 400
    batch_results = []
    for fp in filepaths:
        fp_obj = Path(fp)
        if not fp_obj.is_file():
            batch_results.append({"filepath": fp, "error": "Fichier introuvable"}); continue
        try:
            content = fp_obj.read_text(errors='replace', encoding='utf-8')
            fname   = fp_obj.name
            safe    = mask_sensitive_data(content)
            det     = detect_config_type(fname, safe)
            results = analyze_configuration(det, safe)
            resp    = build_analysis_response(fname, fp, det, results)
            analysis_id = save_analysis(resp, g.current_user['id'])
            resp['analysis_id'] = analysis_id
            batch_results.append(resp)
        except Exception as e:
            batch_results.append({"filepath": fp, "error": str(e)})
    return jsonify({"timestamp": datetime.now().isoformat(), "total_files": len(filepaths), "analyzed": len([r for r in batch_results if "error" not in r]), "results": batch_results})

# ── PDF ───────────────────────────────────────────────────────────────────────
@app.route('/api/report/pdf', methods=['POST'])
@require_auth
def generate_pdf_report():
    data          = request.json or {}
    analysis_data = data.get('analysis')
    if not analysis_data:
        return jsonify({"error": "Données d'analyse requises"}), 400
    pdf_bytes   = build_pdf(analysis_data)
    pdf_filename = 'audit_' + datetime.now().strftime('%Y%m%d_%H%M%S') + '.pdf'
    # Sauvegarder en DB
    analysis_id = analysis_data.get('analysis_id')
    save_pdf(analysis_id, pdf_bytes, pdf_filename, g.current_user['id'])
    return send_file(BytesIO(pdf_bytes), mimetype='application/pdf',
                     as_attachment=True, download_name=pdf_filename)

# ── History ───────────────────────────────────────────────────────────────────
@app.route('/api/history', methods=['GET'])
@require_auth
def get_history():
    db = get_db()
    if not db:
        return jsonify({"error": "Base de données indisponible"}), 503
    page     = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 20))
    ftype    = request.args.get('type', '')       # filter by detected_type
    offset   = (page - 1) * per_page
    user_id  = g.current_user['id']
    role     = g.current_user['role']
    try:
        cur = db.cursor(cursor_factory=RealDictCursor)
        where = "WHERE 1=1"
        params = []
        if role != 'admin':   # analysts only see their own
            where += " AND a.user_id=%s"; params.append(user_id)
        if ftype:
            where += " AND a.detected_type=%s"; params.append(ftype)
        cur.execute(f"""
            SELECT a.id, a.filename, a.filepath, a.detected_type, a.benchmark,
                   a.compliance_score, a.total_rules, a.compliant_count, a.non_compliant_count,
                   a.severity_breakdown, a.created_at,
                   u.username as analyzed_by,
                   (SELECT COUNT(*) FROM pdf_reports p WHERE p.analysis_id=a.id) as pdf_count
            FROM analyses a
            LEFT JOIN users u ON u.id=a.user_id
            {where}
            ORDER BY a.created_at DESC
            LIMIT %s OFFSET %s
        """, params + [per_page, offset])
        rows = [dict(r) for r in cur.fetchall()]
        # Convert datetime to string
        for r in rows:
            r['created_at'] = r['created_at'].isoformat() if r['created_at'] else None
            r['compliance_score'] = float(r['compliance_score']) if r['compliance_score'] else 0
        cur.execute(f"SELECT COUNT(*) as total FROM analyses a {where}", params)
        total = cur.fetchone()['total']
        return jsonify({"analyses": rows, "total": total, "page": page, "per_page": per_page, "pages": (total + per_page - 1) // per_page})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/history/<int:analysis_id>', methods=['GET'])
@require_auth
def get_analysis_detail(analysis_id):
    db = get_db()
    if not db:
        return jsonify({"error": "Base de données indisponible"}), 503
    try:
        cur = db.cursor(cursor_factory=RealDictCursor)
        cur.execute("""
            SELECT a.*, u.username as analyzed_by
            FROM analyses a LEFT JOIN users u ON u.id=a.user_id
            WHERE a.id=%s
        """, (analysis_id,))
        row = cur.fetchone()
        if not row:
            return jsonify({"error": "Analyse introuvable"}), 404
        row = dict(row)
        if g.current_user['role'] != 'admin' and row.get('user_id') != g.current_user['id']:
            return jsonify({"error": "Accès refusé"}), 403
        row['created_at'] = row['created_at'].isoformat() if row['created_at'] else None
        row['compliance_score'] = float(row['compliance_score']) if row['compliance_score'] else 0
        return jsonify(row)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/history/<int:analysis_id>', methods=['DELETE'])
@require_auth
def delete_analysis(analysis_id):
    db = get_db()
    if not db:
        return jsonify({"error": "Base de données indisponible"}), 503
    try:
        cur = db.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT user_id FROM analyses WHERE id=%s", (analysis_id,))
        row = cur.fetchone()
        if not row:
            return jsonify({"error": "Analyse introuvable"}), 404
        if g.current_user['role'] != 'admin' and row['user_id'] != g.current_user['id']:
            return jsonify({"error": "Accès refusé"}), 403
        cur.execute("DELETE FROM analyses WHERE id=%s", (analysis_id,))
        db.commit()
        return jsonify({"message": "Analyse supprimée"})
    except Exception as e:
        db.rollback()
        return jsonify({"error": str(e)}), 500

# Re-générer PDF depuis l'historique
@app.route('/api/history/<int:analysis_id>/pdf', methods=['GET'])
@require_auth
def regenerate_pdf(analysis_id):
    db = get_db()
    if not db:
        return jsonify({"error": "Base de données indisponible"}), 503
    try:
        cur = db.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT * FROM analyses WHERE id=%s", (analysis_id,))
        row = cur.fetchone()
        if not row:
            return jsonify({"error": "Analyse introuvable"}), 404
        row = dict(row)
        if g.current_user['role'] != 'admin' and row.get('user_id') != g.current_user['id']:
            return jsonify({"error": "Accès refusé"}), 403
        analysis_data = {
            "filename":      row['filename'],
            "detected_type": row['detected_type'],
            "benchmark":     row['benchmark'],
            "summary":       row['summary'],
            "results":       row['results'],
        }
        pdf_bytes   = build_pdf(analysis_data)
        pdf_filename = 'audit_' + str(analysis_id) + '_' + datetime.now().strftime('%Y%m%d') + '.pdf'
        save_pdf(analysis_id, pdf_bytes, pdf_filename, g.current_user['id'])
        return send_file(BytesIO(pdf_bytes), mimetype='application/pdf',
                         as_attachment=True, download_name=pdf_filename)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── Statistics ────────────────────────────────────────────────────────────────
@app.route('/api/stats', methods=['GET'])
@require_auth
def get_stats():
    db = get_db()
    if not db:
        return jsonify({'error': 'Base de donnees indisponible'}), 503
    user_id = g.current_user['id']
    role    = g.current_user['role']
    scope   = '' if role == 'admin' else 'WHERE user_id=%s'
    w_and   = '' if role == 'admin' else 'AND user_id=%s'
    params  = [] if role == 'admin' else [user_id]
    try:
        cur = db.cursor(cursor_factory=RealDictCursor)
        # Totaux
        cur.execute(f'SELECT COUNT(*) as total, AVG(compliance_score)::NUMERIC(5,2) as avg_score FROM analyses {scope}', params)
        totals = dict(cur.fetchone())
        # Par type
        cur.execute(f'SELECT detected_type, COUNT(*) as count, ROUND(AVG(compliance_score)::NUMERIC,2) as avg_score FROM analyses {scope} GROUP BY detected_type ORDER BY count DESC', params)
        by_type = [dict(r) for r in cur.fetchall()]
        for t in by_type: t['avg_score'] = float(t['avg_score'] or 0)
        # Timeline — BUG CORRIGÉ : double WHERE évité (scope contient déjà WHERE)
        # Pour l'analyst : WHERE user_id=X AND created_at > ...
        # Pour l'admin   : WHERE created_at > ...
        if role == 'admin':
            cur.execute("""
                SELECT DATE_TRUNC('day', created_at) as day,
                       COUNT(*) as count,
                       ROUND(AVG(compliance_score)::NUMERIC,2) as avg_score
                FROM analyses
                WHERE created_at > NOW() - INTERVAL '30 days'
                GROUP BY day ORDER BY day
            """)
        else:
            cur.execute("""
                SELECT DATE_TRUNC('day', created_at) as day,
                       COUNT(*) as count,
                       ROUND(AVG(compliance_score)::NUMERIC,2) as avg_score
                FROM analyses
                WHERE user_id = %s
                  AND created_at > NOW() - INTERVAL '30 days'
                GROUP BY day ORDER BY day
            """, [user_id])
        timeline = [{'day': str(r['day'])[:10], 'count': int(r['count']), 'avg_score': float(r['avg_score'] or 0)} for r in cur.fetchall()]

        # PDFs — BUG CORRIGÉ : inclure PDFs liés via l'analyse (user_id peut être NULL)
        if role == 'admin':
            cur.execute("SELECT COUNT(*) as total FROM pdf_reports")
        else:
            cur.execute("""
                SELECT COUNT(*) as total FROM pdf_reports p
                WHERE p.user_id = %s
                   OR (p.user_id IS NULL AND p.analysis_id IN (
                       SELECT id FROM analyses WHERE user_id = %s
                   ))
            """, [user_id, user_id])
        pdf_count = int(cur.fetchone()['total'])

        # Severites (JSONB sécurisé)
        severity_totals = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        try:
            cur.execute(
                "SELECT "
                "COALESCE(SUM((severity_breakdown->>'CRITICAL')::int),0) as c, "
                "COALESCE(SUM((severity_breakdown->>'HIGH')::int),     0) as h, "
                "COALESCE(SUM((severity_breakdown->>'MEDIUM')::int),   0) as m, "
                "COALESCE(SUM((severity_breakdown->>'LOW')::int),      0) as l "
                "FROM analyses " + scope,
                params
            )
            row = cur.fetchone()
            if row: severity_totals = {'CRITICAL': int(row['c'] or 0), 'HIGH': int(row['h'] or 0), 'MEDIUM': int(row['m'] or 0), 'LOW': int(row['l'] or 0)}
        except Exception as e2:
            print('[stats] sev query failed:', e2); db.rollback()

        # Top failing rules — BUG CORRIGÉ : filtre user_id via alias de table explicite
        top_failing = []
        try:
            if role == 'admin':
                cur.execute("""
                    SELECT r->>'rule_id'  as rule_id,
                           r->>'name'     as name,
                           r->>'category' as category,
                           r->>'severity' as severity,
                           COUNT(*)       as count
                    FROM   analyses a,
                           jsonb_array_elements(a.results) as r
                    WHERE  (r->>'compliant')::boolean = false
                    GROUP  BY rule_id, name, category, severity
                    ORDER  BY count DESC LIMIT 8
                """)
            else:
                cur.execute("""
                    SELECT r->>'rule_id'  as rule_id,
                           r->>'name'     as name,
                           r->>'category' as category,
                           r->>'severity' as severity,
                           COUNT(*)       as count
                    FROM   analyses a,
                           jsonb_array_elements(a.results) as r
                    WHERE  (r->>'compliant')::boolean = false
                      AND  a.user_id = %s
                    GROUP  BY rule_id, name, category, severity
                    ORDER  BY count DESC LIMIT 8
                """, [user_id])
            top_failing = [dict(r) for r in cur.fetchall()]
            for r in top_failing: r['count'] = int(r['count'])
        except Exception as e3:
            print('[stats] top_failing failed:', e3); db.rollback()
        score_by_type = [{'detected_type': t['detected_type'], 'avg_score': t['avg_score']} for t in by_type]
        return jsonify({'total_analyses': int(totals['total']), 'avg_score': float(totals['avg_score'] or 0), 'by_type': by_type, 'timeline': timeline, 'total_pdfs': pdf_count, 'severity_totals': severity_totals, 'score_by_type': score_by_type, 'top_failing_rules': top_failing})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ── Users (Admin) ─────────────────────────────────────────────────────────────
@app.route('/api/admin/users', methods=['GET'])
@require_admin
def list_users():
    db = get_db()
    if not db:
        return jsonify({"error": "Base de données indisponible"}), 503
    cur = db.cursor(cursor_factory=RealDictCursor)
    cur.execute("SELECT id, username, email, role, is_active, created_at, last_login FROM users ORDER BY created_at DESC")
    rows = [dict(r) for r in cur.fetchall()]
    for r in rows:
        r['created_at'] = r['created_at'].isoformat() if r['created_at'] else None
        r['last_login']  = r['last_login'].isoformat()  if r['last_login']  else None
    return jsonify(rows)

@app.route('/api/admin/users/<int:uid>', methods=['PATCH'])
@require_admin
def update_user(uid):
    data = request.json or {}
    db   = get_db()
    if not db:
        return jsonify({"error": "Base de données indisponible"}), 503
    allowed = {}
    if 'role'      in data: allowed['role']      = data['role']
    if 'is_active' in data: allowed['is_active'] = data['is_active']
    if not allowed:
        return jsonify({"error": "Aucun champ modifiable fourni"}), 400
    try:
        cur = db.cursor()
        sets   = ", ".join(f"{k}=%s" for k in allowed)
        values = list(allowed.values()) + [uid]
        cur.execute(f"UPDATE users SET {sets} WHERE id=%s", values)
        db.commit()
        return jsonify({"message": "Utilisateur mis à jour"})
    except Exception as e:
        db.rollback()
        return jsonify({"error": str(e)}), 500

# ── Benchmarks ────────────────────────────────────────────────────────────────
@app.route('/api/benchmarks', methods=['GET'])
def get_benchmarks():
    return jsonify([{"id": k, "name": v["name"], "rules_count": len(v["rules"])} for k, v in SECURITY_BENCHMARKS.items()])



# ── Init DB on startup ────────────────────────────────────────────────────────
with app.app_context():
    init_db()

if __name__ == '__main__':
    print("=" * 60)
    print("Config Audit Pro - Backend Complet v3.0")
    print("Base de données : config_audit (PostgreSQL)")
    print("http://127.0.0.1:5000")
    print("=" * 60)
    app.run(debug=True, host='127.0.0.1', port=5000)
