# Backend GFASS — Module Recouvrement & Dépistage

Bienvenue sur le service backend de **GFASS**, dédié spécifiquement à la gestion du **Recouvrement de Créances et du Dépistage (Localisation de Débiteurs)**.

Ce module est conçu pour opérer de façon modulaire et cloisonnée, interagissant de manière sécurisée avec le **Portail Banque** et le **Portail GFASC**.

---

## 🚀 Démarrage Rapide

### Prérequis
- Node.js >= 20.x
- PostgreSQL 15+ ou instance Docker
- npm ou pnpm

### Installation
```bash
npm install
```

### Configuration des variables d'environnement (`.env`)
```env
PORT=4000
DATABASE_URL="postgresql://postgres:postgres@localhost:5432/gfass_recovery?schema=public"
JWT_SECRET="super-secret-key-gfass-2026"
CORS_ORIGIN="http://localhost:5173"
S3_ENDPOINT="https://s3.amazonaws.com"
S3_BUCKET="gfass-recovery-documents"
```

### Initialisation de la Base de Données
```bash
npm run prisma:generate
npm run prisma:migrate
```

### Lancement du serveur en mode développement
```bash
npm run dev
```

---

## 📁 Architecture des Dossiers

```
Backend-GFass/
├── ARCHITECTURE.md          # Guide d'architecture DDD & flux transactionnels
├── API_SPECIFICATION.md     # Contrat d'interface REST & payloads JSON
├── prisma/
│   └── schema.prisma        # Schéma relationnel (Recouvrement, Dépistage, AR, Actions)
├── src/
│   ├── app.ts               # Configuration Express & Middlewares
│   ├── server.ts            # Point d'entrée & écoute HTTP
│   ├── common/              # Middlewares d'auth, erreurs, logger
│   └── modules/             # Modules métier
│       ├── recovery/        # Dossiers de recouvrement, mandats, pièces jointes
│       ├── investigation/   # Dépistage & localisation débiteur
│       └── reporting/       # Accusés de réception & rapports actualisés
└── package.json
```

---

## 🔒 Principes Clés de Sécurité
1. **Séparation des Portails** : Les rôles `BANK_AGENT` et `GFASC_OFFICER` disposent de permissions distinctes validées par JWT.
2. **Inaltérabilité de l'Accusé de Réception** : Tout AR généré est scellé avec un hash cryptographique SHA-256 stocké en base.
3. **Traçabilité des Enquêtes de Dépistage** : Chaque résultat de géolocalisation et contact débiteur est tracé et audité.
