# ══════════════════════════════════════════════════════════
#  Config Audit Pro v3 — Guide d'installation PostgreSQL
# ══════════════════════════════════════════════════════════

## 1. Installer PostgreSQL (Windows)
# Télécharger depuis : https://www.postgresql.org/download/windows/
# Installer avec le mot de passe "postgres" pour l'utilisateur postgres

## 2. Créer la base de données
# Ouvrir pgAdmin ou psql et exécuter :

psql -U postgres -c "CREATE DATABASE config_audit;"
psql -U postgres -c "CREATE USER config_user WITH PASSWORD 'config_pass';"
psql -U postgres -c "GRANT ALL PRIVILEGES ON DATABASE config_audit TO config_user;"

## 3. Installer les dépendances Python
pip install -r requirements.txt

## 4. Configurer les variables d'environnement (optionnel)
# Par défaut le backend utilise :
#   DB_HOST     = localhost
#   DB_PORT     = 5432
#   DB_NAME     = config_audit
#   DB_USER     = postgres
#   DB_PASSWORD = postgres
#
# Pour personnaliser, créer un fichier .env ou définir les variables :

set DB_HOST=localhost
set DB_PORT=5432
set DB_NAME=config_audit
set DB_USER=postgres
set DB_PASSWORD=postgres
set SECRET_KEY=votre-cle-secrete-jwt

## 5. Lancer le backend (les tables sont créées automatiquement au démarrage)
python config_audit_backend.py

## 6. Ouvrir le frontend
# Ouvrir config_audit_frontend.html dans le navigateur
# Compte admin par défaut : admin / Admin@1234

# ══════════════════════════════════════════════════════════
#  Structure de la base de données
# ══════════════════════════════════════════════════════════

# TABLE: users
#   id, username, email, password_hash, role (admin|analyst|viewer), is_active, created_at, last_login

# TABLE: user_sessions
#   id, user_id, jti (JWT ID), expires_at, created_at, revoked

# TABLE: analyses
#   id, user_id, filename, filepath, detected_type, benchmark,
#   compliance_score, total_rules, compliant_count, non_compliant_count,
#   severity_breakdown (JSONB), results (JSONB), summary (JSONB), created_at

# TABLE: pdf_reports
#   id, analysis_id, user_id, filename, file_data (BYTEA), file_size, created_at

# ══════════════════════════════════════════════════════════
#  Endpoints API v3
# ══════════════════════════════════════════════════════════

# AUTH (pas besoin de token)
# POST /api/auth/login       { username, password }  → { token, user }
# POST /api/auth/register    { username, email, password } → { token, user }

# AUTH (token requis — Header: Authorization: Bearer <token>)
# GET  /api/auth/me          → user info
# POST /api/auth/logout      → révoque le token

# SCAN & ANALYSE (token requis)
# GET  /api/system-info      → OS, chemins suggérés, statut DB
# POST /api/scan             { path } → liste des fichiers
# POST /api/analyze          { filepath } → résultat + sauvegardé en DB
# POST /api/analyze/batch    { filepaths: [] } → résultats batch + sauvegardés
# POST /api/report/pdf       { analysis } → PDF téléchargeable + sauvegardé

# HISTORIQUE (token requis)
# GET  /api/history                     → liste paginée des analyses
# GET  /api/history/<id>                → détail d'une analyse
# GET  /api/history/<id>/pdf            → re-générer le PDF depuis l'historique
# DELETE /api/history/<id>             → supprimer une analyse

# STATISTIQUES (token requis)
# GET  /api/stats            → KPIs, timeline 30j, répartition par type

# ADMIN (rôle admin requis)
# GET  /api/admin/users      → liste des utilisateurs
# PATCH /api/admin/users/<id> { role, is_active } → modifier un utilisateur
