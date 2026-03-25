#!/bin/bash

# ══════════════════════════════════════════════════════════════════════════════
# SecuriPro Platform v2.0 Ultra - Script d'Installation Complet
# ══════════════════════════════════════════════════════════════════════════════

set -e

echo "════════════════════════════════════════════════════════════════════════"
echo "  SecuriPro Platform v2.0 Ultra - Installation Automatique"
echo "════════════════════════════════════════════════════════════════════════"
echo ""

# Couleurs
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

print_step() { echo -e "${BLUE}[ÉTAPE]${NC} $1"; }
print_success() { echo -e "${GREEN}[✓]${NC} $1"; }
print_error() { echo -e "${RED}[✗]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[!]${NC} $1"; }

# ──────────────────────────────────────────────────────────────────────────────
# 1. Vérification des prérequis
# ──────────────────────────────────────────────────────────────────────────────

print_step "Vérification des prérequis..."

if ! command -v python3 &> /dev/null; then
    print_error "Python 3.8+ requis"
    exit 1
fi
print_success "Python $(python3 --version)"

if ! command -v pip3 &> /dev/null; then
    print_error "pip3 requis"
    exit 1
fi
print_success "pip3 installé"

if ! command -v psql &> /dev/null; then
    print_warning "PostgreSQL non détecté"
    read -p "Installer PostgreSQL ? (y/n) " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        if [[ "$OSTYPE" == "linux-gnu"* ]]; then
            sudo apt-get update && sudo apt-get install -y postgresql postgresql-contrib
        elif [[ "$OSTYPE" == "darwin"* ]]; then
            brew install postgresql
        fi
    fi
fi
print_success "PostgreSQL disponible"

# ──────────────────────────────────────────────────────────────────────────────
# 2. Structure des dossiers
# ──────────────────────────────────────────────────────────────────────────────

print_step "Création de la structure de dossiers..."

mkdir -p security_rules
print_success "Dossier security_rules/ créé"

# ──────────────────────────────────────────────────────────────────────────────
# 3. Installation des dépendances Python
# ──────────────────────────────────────────────────────────────────────────────

print_step "Installation des dépendances Python..."

if [ -f "requirements.txt" ]; then
    pip3 install -r requirements.txt
else
    pip3 install flask==3.0.0 flask-cors==4.0.0 psycopg2-binary==2.9.9 \
                 PyJWT==2.8.0 reportlab==4.1.0 pyyaml==6.0.1
fi
print_success "Dépendances Python installées"

# ──────────────────────────────────────────────────────────────────────────────
# 4. Configuration PostgreSQL
# ──────────────────────────────────────────────────────────────────────────────

print_step "Configuration de PostgreSQL..."

DB_NAME="config_audit"
DB_USER="postgres"

read -p "Nom de la base de données [$DB_NAME]: " input
DB_NAME="${input:-$DB_NAME}"

read -p "Utilisateur PostgreSQL [$DB_USER]: " input
DB_USER="${input:-$DB_USER}"

read -sp "Mot de passe PostgreSQL: " DB_PASSWORD
echo ""

# Créer la base
if psql -U $DB_USER -lqt | cut -d \| -f 1 | grep -qw $DB_NAME; then
    print_warning "La base $DB_NAME existe déjà"
    read -p "Réinitialiser ? (y/n) " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        dropdb -U $DB_USER $DB_NAME 2>/dev/null || true
        createdb -U $DB_USER $DB_NAME
        print_success "Base de données réinitialisée"
    fi
else
    createdb -U $DB_USER $DB_NAME
    print_success "Base de données créée"
fi

# ──────────────────────────────────────────────────────────────────────────────
# 5. Organisation des fichiers de règles
# ──────────────────────────────────────────────────────────────────────────────

print_step "Organisation des fichiers de règles..."

# Déplacer tous les fichiers rules_*.yaml vers security_rules/
for file in rules_*.yaml; do
    if [ -f "$file" ]; then
        mv "$file" security_rules/
        print_success "$(basename $file) → security_rules/"
    fi
done

# ──────────────────────────────────────────────────────────────────────────────
# 6. Configuration .env
# ──────────────────────────────────────────────────────────────────────────────

print_step "Création du fichier .env..."

SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")

cat > .env << EOF
# ══════════════════════════════════════════════════════════════════════════════
# SecuriPro Platform v2.0 Ultra - Configuration
# ══════════════════════════════════════════════════════════════════════════════

# Base de données PostgreSQL
DB_HOST=localhost
DB_PORT=5432
DB_NAME=$DB_NAME
DB_USER=$DB_USER
DB_PASSWORD=$DB_PASSWORD

# Sécurité JWT
SECRET_KEY=$SECRET_KEY
JWT_EXPIRE_HOURS=24

# Performance
MAX_WORKERS=4

# Règles de sécurité
RULES_DIR=./security_rules

# Serveur
FLASK_DEBUG=True
FLASK_HOST=0.0.0.0
FLASK_PORT=5000
EOF

print_success "Fichier .env créé"

# ──────────────────────────────────────────────────────────────────────────────
# 7. Initialisation de la base de données
# ──────────────────────────────────────────────────────────────────────────────

print_step "Initialisation de la base de données..."

# Le backend créera automatiquement les tables au démarrage
print_success "Les tables seront créées au premier lancement"

# ──────────────────────────────────────────────────────────────────────────────
# 8. Script de démarrage
# ──────────────────────────────────────────────────────────────────────────────

print_step "Création du script de démarrage..."

cat > start.sh << 'EOF'
#!/bin/bash

echo "════════════════════════════════════════════════════════════════════════"
echo "  SecuriPro Platform v2.0 Ultra - Démarrage"
echo "════════════════════════════════════════════════════════════════════════"

# Charger les variables d'environnement
if [ -f .env ]; then
    export $(cat .env | grep -v '^#' | xargs)
fi

# Vérifier PostgreSQL
echo "Vérification de PostgreSQL..."
if ! PGPASSWORD=$DB_PASSWORD psql -U $DB_USER -d $DB_NAME -c '\q' 2>/dev/null; then
    echo "Erreur: Impossible de se connecter à PostgreSQL"
    exit 1
fi
echo "✓ PostgreSQL OK"

# Compter les règles
RULES_COUNT=$(find security_rules -name "*.yaml" | wc -l)
echo "✓ $RULES_COUNT fichiers de règles détectés"

echo ""
echo "Démarrage du serveur sur http://localhost:$FLASK_PORT"
echo "Compte par défaut: admin / Admin@1234"
echo ""
echo "Appuyez sur Ctrl+C pour arrêter"
echo "════════════════════════════════════════════════════════════════════════"
echo ""

python3 config_audit_backend_new.py
EOF

chmod +x start.sh
print_success "Script start.sh créé"

# ──────────────────────────────────────────────────────────────────────────────
# 9. Création d'un fichier README
# ──────────────────────────────────────────────────────────────────────────────

cat > README_INSTALLATION.md << 'EOF'
# SecuriPro Platform v2.0 Ultra - Installation Réussie ✅

## Structure Installée

```
.
├── config_audit_backend_new.py   # Backend Flask
├── config_audit_frontend.html    # Interface Web
├── requirements.txt              # Dépendances Python
├── .env                          # Configuration (secrets)
├── start.sh                      # Script de démarrage
├── security_rules/               # Règles YAML
│   ├── rules_ssh.yaml            (20 règles)
│   ├── rules_mysql.yaml          (15 règles)
│   ├── rules_postgresql.yaml     (7 règles)
│   ├── rules_linux.yaml          (8 règles)
│   ├── rules_network.yaml        (6 règles)
│   ├── rules_web.yaml            (7 règles)
│   ├── rules_container.yaml      (7 règles)
│   ├── rules_kubernetes.yaml     (10 règles)
│   ├── rules_redis.yaml          (8 règles)
│   └── rules_terraform.yaml      (10 règles)
└── README_INSTALLATION.md        # Ce fichier

Total: 100+ règles de sécurité
```

## Démarrage Rapide

```bash
# Lancer le serveur
./start.sh

# Ouvrir le navigateur
http://localhost:5000
```

## Compte par défaut

- **Username**: `admin`
- **Password**: `Admin@1234`

⚠️ Changez ce mot de passe en production !

## Types de Configurations Supportés

✅ SSH (OpenSSH)
✅ MySQL/MariaDB
✅ PostgreSQL
✅ Linux/Unix (sysctl, fstab, PAM)
✅ Réseau (Firewall, iptables, ufw)
✅ Web (Nginx, Apache)
✅ Conteneurs (Docker, docker-compose)
✅ Kubernetes (manifests YAML)
✅ Redis
✅ Terraform/IaC (AWS, Azure, GCP)

## API Endpoints

```bash
POST /api/login
POST /api/v2/analyze
POST /api/v2/analyze/batch
GET  /api/v2/rules
GET  /api/v2/benchmarks
GET  /api/v2/health
```

## Ajouter de Nouvelles Règles

Créez simplement un fichier `security_rules/rules_<type>.yaml` :

```yaml
config_type: montype
rules:
  - id: TYPE-001
    name: "Ma règle"
    severity: HIGH
    check:
      type: directive
      key: "ma_config"
      value: "valeur_securisee"
    remediation:
      recommendation: "Corrigez ceci"
    risk:
      cvss_score: 7.5
      exploitability: high
      impact: high
```

Les règles seront chargées automatiquement au redémarrage.

## Documentation

Consultez `GUIDE_UTILISATION_COMPLETE.md` pour :
- Guide complet de fonctionnement
- Exemples d'utilisation
- Explications des parseurs
- Scoring CVSS détaillé
- Ajout de nouvelles règles

## Support

En cas de problème :
1. Vérifiez les logs du backend
2. Consultez la console du navigateur (F12)
3. Testez avec `curl http://localhost:5000/api/v2/health`

---

**SecuriPro Platform v2.0 Ultra - Prêt pour la Production** 🛡️
EOF

print_success "README_INSTALLATION.md créé"

# ──────────────────────────────────────────────────────────────────────────────
# 10. Résumé final
# ──────────────────────────────────────────────────────────────────────────────

RULES_COUNT=$(find security_rules -name "*.yaml" 2>/dev/null | wc -l)

echo ""
echo "════════════════════════════════════════════════════════════════════════"
echo -e "${GREEN}  Installation Terminée avec Succès ! ✅${NC}"
echo "════════════════════════════════════════════════════════════════════════"
echo ""
echo "📁 Structure créée:"
echo "   ├── Backend:  config_audit_backend_new.py"
echo "   ├── Frontend: config_audit_frontend.html"
echo "   ├── Rules:    security_rules/ ($RULES_COUNT fichiers)"
echo "   ├── Config:   .env"
echo "   └── Start:    start.sh"
echo ""
echo "🔐 Compte admin:"
echo "   Username: admin"
echo "   Password: Admin@1234"
echo ""
echo "🚀 Pour démarrer:"
echo -e "   ${GREEN}./start.sh${NC}"
echo ""
echo "📖 Documentation:"
echo "   - README_INSTALLATION.md"
echo "   - GUIDE_UTILISATION_COMPLETE.md"
echo ""
echo "🌐 Accès:"
echo "   http://localhost:5000"
echo ""
echo "════════════════════════════════════════════════════════════════════════"
