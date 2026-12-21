# Architecture Backend GFASS — Module Recouvrement & Plateforme Globale

## 1. Vision et Contexte Métier

Le groupe **GFASS (Global Financial Authentication Services)** opère deux lignes de services financières distinctes mais complémentaires au sein de sa plateforme :
1. **Vérification Financière (CanVerify)** : Certification des attestations de solvabilité, vérification de soldes pour projets d'études/visas, et émission des documents RVD (Relevé de Vérification Documentée).
2. **Recouvrement de Créances & Dépistage (GFASC Recovery)** : Gestion du cycle complet de recouvrement de créances bancaires en souffrance et investigations pour la localisation des débiteurs en fuite ou sans adresse connue (Skip-tracing).

Le présent document définit l'architecture backend complète du **Module Recouvrement**, opérant en stricte séparation avec la vérification financière et interconnectant deux portails exclusifs :
- **Le Portail Banque (Donneur d'ordre)**
- **Le Portail GFASC (Cabinet de recouvrement & investigations)**

---

## 2. Principes Fondamentaux d'Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                        PORTAILS CLIENTS / AGENTS                       │
├───────────────────────────────────┬────────────────────────────────────┤
│           PORTAIL BANQUE          │            PORTAIL GFASC           │
│   (Transmission, Pièces, Paiement) │ (Accusé Réception, Dépistage, Suivi)│
└─────────────────┬─────────────────┴──────────────────┬─────────────────┘
                  │                                    │
                  ▼                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│               API GATEWAY / KONG / NGINX REVERSE PROXY                 │
│         - Rate Limiting   - JWT / mTLS Auth   - Audit Logging          │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                  ┌─────────────────┴─────────────────┐
                  ▼                                   ▼
┌───────────────────────────────────┐ ┌───────────────────────────────────┐
│     DOMAINE RECOUVREMENT (CORE)   │ │      DOMAINE DÉPISTAGE (TRACE)    │
│  - Transmission des dossiers      │ │  - Paiement frais d'investigation │
│  - Validation du Mandat type      │ │  - Gestion des fiches d'enquête   │
│  - Contrôle des 5 Pièces Jointes  │ │  - Localisation géographique      │
│  - Cycle de vie du dossier        │ │  - Compte rendu d'enquête certifié│
└─────────────────┬─────────────────┘ └─────────────────┬─────────────────┘
                  │                                     │
                  ├─────────────────┬───────────────────┤
                  ▼                 ▼                   ▼
┌──────────────────────┐ ┌─────────────────────┐ ┌───────────────────────┐
│ ACCUSÉ DE RÉCEPTION  │ │ RAPPORT ACTUALISÉ   │ │ GESTION DES DOCUMENTS │
│  - Horodatage certifié│ │  - Échéancier       │ │  - S3 / MinIO Object  │
│  - Hash SHA-256 scellé│ │  - Paiements reçus  │ │  - Chiffrement AES-256│
│  - Numérotation unique│ │  - Audit des actions│ │  - Scan antivirus Clam│
└──────────────────────┘ └─────────────────────┘ └───────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                     INFRASTRUCTURE & PERSISTANCE                       │
│      - PostgreSQL 16 (Données transactionnelles & relations strictes)   │
│      - Redis 7 (Cache, Sessions, Queues BullMQ pour rapports et emails) │
│      - Stockage Objets Chiffré S3 / Ceph (Pièces jointes, Mandats, PDFs) │
└────────────────────────────────────────────────────────────────────────┘
```

### Règles d'or :
- **Isolation stricte** : Les tables et endpoints de Recouvrement sont isolés des tables de Vérification Candidat.
- **Inaltérabilité & Audit Trail** : Tout accusé de réception émis par GFASC reçoit une empreinte SHA-256 immuable.
- **Sécurité bancaire** : Pièces stockées chiffrées au repos (AES-256) et contrôlées par antivirus à l'ingestion.
- **Idempotence** : Transmission des dossiers et paiements de frais avec header `Idempotency-Key`.

---

## 3. Workflow Métier Détaillé

### Phase 1 : Côté Portail Banque
1. **Téléchargement du Mandat de Recouvrement Type** :
   - La banque télécharge le modèle officiel GFASC pré-rempli avec les mentions légales et le cadre de mandat d'encaissement et de dépistage.
2. **Transmission du Dossier** :
   - Saisie des métadonnées du débiteur (identité, compte, solde débiteur, date du défaut).
   - Dépôt obligatoire du mandat signé électroniquement ou manuscrit.
   - Dépôt des pièces jointes requises :
     * *Convention de crédit* (contrat initial de prêt ou facilités de caisse).
     * *Historique du compte* (extraits bancaires retraçant les mouvements jusqu'au défaut).
     * *Diverses relances* (mises en demeure, courriers RAR, sommations d'huissier).
     * *Procès-verbal d'arrêté du solde* (acte clôturant juridiquement le compte débiteur).
     * *Autres pièces justificatives* (cautions, garanties réelles, fiches d'adresses).
3. **Paiement des Frais de Dépistage** :
   - Facturation forfaitaire pour initier les investigations de localisation du débiteur.
   - Mode de règlement : débit de compte partenaire pré-autorisé ou virement direct.
   - Déclenchement automatique de l'ordre d'investigation après succès du paiement.

### Phase 2 : Côté Portail GFASC
1. **Accusé de Réception du Dossier** :
   - Dès réception et contrôle de la complétude documentaire, GFASC émet l'Accusé de Réception formel (`AR-REC-YYYY-XXXXX`).
   - L'AR détaille l'état de chaque pièce justificative reçue, la date et heure d'enregistrement, et l'identifiant de l'agent instructeur.
   - La banque est notifiée en temps réel et peut télécharger l'AR scellé.
2. **Compte Rendu du Dépistage (Investigation)** :
   - Les enquêteurs de terrain et OSINT de GFASC mènent les investigations pour localiser l'adresse physique, l'employeur et les coordonnées du débiteur.
   - Rédaction du *Compte Rendu de Dépistage* :
     * Nouvelle adresse physique vérifiée (avec quartier, repères géographiques et statut d'occupation).
     * Numéros de téléphone opérationnels et email.
     * Employeur actuel ou activité génératrice de revenus.
     * Niveau de certitude (Score de confiance 1 à 100%).
   - Publication du compte rendu vers le portail Banque.
3. **Rapport Actualisé du Recouvrement** :
   - Suivi permanent et chronologique des démarches :
     * Actions amiables menées (visites terrain, notifications, entretiens).
     * Accords transactionnels et plans d'apurement signés (échéanciers).
     * Encaissements réels constatés et reversements à la banque.
     * Taux de recouvrement en temps réel (`montant recouvré / montant confié`).
     * Rapport consolidé périodique téléchargeable (PDF / Excel).

---

## 4. Spécification des Modèles de Données (PostgreSQL)

### 4.1 Entité `recovery_cases` (Dossier de Recouvrement)
| Colonne | Type | Description |
|---|---|---|
| `id` | UUID (PK) | Identifiant unique du dossier |
| `reference` | VARCHAR(32) (UNIQUE) | Référence publique (ex: `REC-2026-0042`) |
| `bank_id` | UUID (FK) | Banque émettrice |
| `debtor_name` | VARCHAR(128) | Nom et prénom du débiteur |
| `debtor_national_id` | VARCHAR(64) | CIN ou numéro de passeport |
| `debtor_account_number` | VARCHAR(64) | Numéro du compte bancaire débiteur |
| `principal_amount` | NUMERIC(14,2) | Montant en principal de la créance |
| `interest_amount` | NUMERIC(14,2) | Intérêts et pénalités de retard |
| `total_debt_amount` | NUMERIC(14,2) | Dette globale exigible |
| `currency` | VARCHAR(3) | Devise (XAF, EUR, CAD, etc.) |
| `last_known_address` | TEXT | Dernière adresse connue fournie par la banque |
| `status` | VARCHAR(32) | Statut (`TRANSMITTED`, `AR_ISSUED`, `INVESTIGATION`, `AMIABLE`, `PLAN_ACTIVE`, `CLOSED`) |
| `created_at` | TIMESTAMPTZ | Horodatage de création |
| `updated_at` | TIMESTAMPTZ | Dernière mise à jour |

### 4.2 Entité `recovery_attachments` (Pièces Jointes)
| Colonne | Type | Description |
|---|---|---|
| `id` | UUID (PK) | Identifiant unique du document |
| `case_id` | UUID (FK) | Référence du dossier |
| `type` | VARCHAR(32) | Type : `MANDATE`, `CREDIT_AGREEMENT`, `ACCOUNT_HISTORY`, `REMINDER_NOTICE`, `BALANCE_STATEMENT`, `OTHER` |
| `file_name` | VARCHAR(255) | Nom du fichier d'origine |
| `file_size` | INTEGER | Taille en octets |
| `mime_type` | VARCHAR(64) | Format (application/pdf, image/jpeg) |
| `storage_url` | TEXT | Chemin dans le stockage S3 chiffré |
| `checksum_sha256` | VARCHAR(64) | Empreinte de vérification d'intégrité |
| `is_verified` | BOOLEAN | Validé par l'agent GFASC |
| `uploaded_at` | TIMESTAMPTZ | Date de dépôt |

### 4.3 Entité `investigation_cases` (Dépistage & Localisation)
| Colonne | Type | Description |
|---|---|---|
| `id` | UUID (PK) | Identifiant unique de l'enquête |
| `case_id` | UUID (FK, UNIQUE) | Dossier de recouvrement associé |
| `fee_amount` | NUMERIC(10,2) | Montant des frais de dépistage |
| `fee_status` | VARCHAR(32) | `PENDING_PAYMENT`, `PAID`, `REFUNDED` |
| `fee_paid_at` | TIMESTAMPTZ | Date de paiement des frais |
| `investigator_id` | UUID (FK) | Agent enquêteur GFASC assigné |
| `investigation_status` | VARCHAR(32) | `AWAITING_PAYMENT`, `IN_PROGRESS`, `LOCATED`, `UNTRACEABLE`, `CLOSED` |
| `located_address` | TEXT | Nouvelle adresse physique confirmée |
| `located_city` | VARCHAR(128) | Ville de localisation |
| `located_gps` | VARCHAR(64) | Coordonnées GPS / Géolocalisation |
| `located_phone` | VARCHAR(64) | Numéro de contact identifié |
| `current_employer` | VARCHAR(128) | Employeur actuel / Activité |
| `confidence_score` | INTEGER | Score de certitude (0 à 100%) |
| `report_summary` | TEXT | Compte rendu détaillé d'enquête |
| `report_issued_at` | TIMESTAMPTZ | Date d'émission du compte rendu |

### 4.4 Entité `acknowledgment_receipts` (Accusé de Réception GFASC)
| Colonne | Type | Description |
|---|---|---|
| `id` | UUID (PK) | Identifiant de l'accusé |
| `receipt_number` | VARCHAR(32) (UNIQUE) | Numéro d'AR (ex: `AR-2026-REC-0012`) |
| `case_id` | UUID (FK, UNIQUE) | Dossier concerné |
| `issued_by_user_id` | UUID (FK) | Agent GFASC validateur |
| `digital_seal_hash` | VARCHAR(64) | Hash SHA-256 de scellement |
| `compliance_status` | VARCHAR(32) | `FULL_COMPLIANCE`, `CONDITIONAL`, `REJECTED` |
| `issued_at` | TIMESTAMPTZ | Date et heure officielles d'émission |

### 4.5 Entités `recovery_actions` & `recovery_reports` (Rapport Actualisé)
| Colonne | Type | Description |
|---|---|---|
| `id` | UUID (PK) | Identifiant de l'action / rapport |
| `case_id` | UUID (FK) | Dossier concerné |
| `action_type` | VARCHAR(32) | `PHONE_CALL`, `FIELD_VISIT`, `FORMAL_NOTICE`, `PAYMENT_AGREEMENT`, `COLLECTED_PAYMENT` |
| `amount_collected` | NUMERIC(14,2) | Montant encaissé lors de cette action (le cas échéant) |
| `notes` | TEXT | Compte rendu de l'action menée |
| `performed_by` | VARCHAR(128) | Nom de l'agent ou négociateur |
| `action_date` | TIMESTAMPTZ | Date de réalisation |
