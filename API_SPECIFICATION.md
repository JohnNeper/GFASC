# Spécifications de l'API REST — Module Recouvrement & Dépistage GFASS

Cette API sépare strictement les opérations du **Portail Banque** et du **Portail GFASC**.

---

## 1. Portail Banque (`/api/v1/bank/recovery`)

### 1.1 Téléchargement du Modèle de Mandat
- **GET** `/api/v1/bank/recovery/mandate-template`
  - **Description** : Renvoie le modèle officiel GFASC de mandat de recouvrement en PDF ou Word pré-rempli avec les coordonnées de la banque.
  - **Réponse** : Fichier binaire avec `Content-Disposition: attachment; filename="Mandat_Recouvrement_GFASC_Modele.pdf"`.

### 1.2 Transmission d'un Dossier de Recouvrement
- **POST** `/api/v1/bank/recovery/cases`
  - **Headers** : `Authorization: Bearer <token_banque>`, `Idempotency-Key: <uuid>`
  - **Body (Multipart/Form-Data ou JSON avec clés S3)** :
    ```json
    {
      "debtorName": "Jean-Pierre Manga",
      "debtorNationalId": "104928491",
      "debtorAccountNumber": "00248-109482910-44",
      "debtorPhone": "+237 699 00 11 22",
      "lastKnownAddress": "Bastos, Yaoundé, Cameroun",
      "principalAmount": 15000000,
      "interestAmount": 1850000,
      "currency": "XAF",
      "defaultDate": "2025-11-15",
      "attachments": [
        { "type": "MANDATE", "fileName": "Mandat_Signe_BA.pdf", "storageKey": "rec/m1.pdf" },
        { "type": "CREDIT_AGREEMENT", "fileName": "Convention_Credit_Signee.pdf", "storageKey": "rec/c1.pdf" },
        { "type": "ACCOUNT_HISTORY", "fileName": "Releve_Compte_Historique.pdf", "storageKey": "rec/h1.pdf" },
        { "type": "REMINDER_NOTICE", "fileName": "Mises_en_demeure_2025.pdf", "storageKey": "rec/r1.pdf" },
        { "type": "BALANCE_STATEMENT", "fileName": "PV_Arrete_Solde_Certifie.pdf", "storageKey": "rec/pv1.pdf" },
        { "type": "OTHER", "fileName": "Caution_Solidaire.pdf", "storageKey": "rec/o1.pdf" }
      ]
    }
    ```
  - **Réponse** (201 Created) :
    ```json
    {
      "success": true,
      "caseId": "uuid-case-1",
      "reference": "REC-2026-00104",
      "status": "TRANSMITTED",
      "message": "Dossier transmis avec succès à GFASC. En attente d'émission de l'accusé de réception."
    }
    ```

### 1.3 Paiement des Frais de Dépistage
- **POST** `/api/v1/bank/recovery/cases/:caseId/investigation-fee/pay`
  - **Body** :
    ```json
    {
      "paymentMethod": "PARTNER_ACCOUNT_DEBIT", // ou "BANK_TRANSFER", "CARD"
      "amount": 350.00,
      "currency": "CAD"
    }
    ```
  - **Réponse** (200 OK) :
    ```json
    {
      "success": true,
      "receiptNumber": "REC-FEE-2026-0042",
      "paidAt": "2026-10-14T08:00:00Z",
      "investigationStatus": "IN_PROGRESS",
      "message": "Frais de dépistage validés. L'équipe d'investigation GFASC est mobilisée."
    }
    ```

### 1.4 Consultation du Suivi Côté Banque
- **GET** `/api/v1/bank/recovery/cases` : Liste des dossiers de la banque.
- **GET** `/api/v1/bank/recovery/cases/:caseId` : Fiche détaillée (AR, état du dépistage, rapport actualisé).

---

## 2. Portail GFASC (`/api/v1/gfasc/recovery`)

### 2.1 Émission de l'Accusé de Réception (AR)
- **POST** `/api/v1/gfasc/recovery/cases/:caseId/acknowledgment`
  - **Description** : Génère l'accusé de réception formel horodaté avec hash numérique scellé.
  - **Body** :
    ```json
    {
      "complianceStatus": "FULL_COMPLIANCE", // ou "CONDITIONAL", "REJECTED"
      "remarks": "Mandat conforme et 5 pièces justificatives complètes et certifiées conformes."
    }
    ```
  - **Réponse** (201 Created) :
    ```json
    {
      "receiptNumber": "AR-REC-2026-00084",
      "caseId": "uuid-case-1",
      "issuedAt": "2026-10-14T08:15:00Z",
      "digitalSealHash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "downloadUrl": "/api/v1/documents/ar/AR-REC-2026-00084.pdf"
    }
    ```

### 2.2 Compte Rendu du Dépistage (Investigation)
- **POST** `/api/v1/gfasc/investigations/:caseId/report`
  - **Description** : L'enquêteur saisit les résultats de la localisation du débiteur.
  - **Body** :
    ```json
    {
      "investigationStatus": "LOCATED", // ou "UNTRACEABLE", "IN_PROGRESS"
      "locatedAddress": "Villa 14, Rue 1.842, Quartier Santa Barbara",
      "locatedCity": "Yaoundé",
      "locatedCoordinates": "3.8841, 11.5124",
      "locatedPhone": "+237 677 88 99 00",
      "currentEmployer": "Société Camerounaise de BTP (Directeur Technique)",
      "confidenceScore": 95,
      "reportSummary": "Débiteur formellement localisé à sa nouvelle résidence principale suite à filature et recoupement des registres d'employeur. Présence physique confirmée."
    }
    ```
  - **Réponse** (200 OK) :
    ```json
    {
      "success": true,
      "reportIssuedAt": "2026-10-14T09:30:00Z",
      "notifiedBank": true
    }
    ```

### 2.3 Journal des Actions et Rapport Actualisé de Recouvrement
- **POST** `/api/v1/gfasc/recovery/cases/:caseId/actions`
  - **Description** : Enregistre une action de recouvrement (appel, mise en demeure, versement).
  - **Body** :
    ```json
    {
      "actionType": "PAYMENT_AGREEMENT",
      "amountCollected": 2500000.00,
      "description": "Entretien avec le débiteur à son nouveau bureau. Signature d'un protocole d'accord d'apurement avec premier versement immédiat de 2.500.000 XAF.",
      "performedBy": "Paul Atangana (Responsable Contentieux GFASC)"
    }
    ```

- **GET** `/api/v1/gfasc/recovery/cases/:caseId/summary-report`
  - **Description** : Génère le rapport consolidé actualisé du dossier pour transmission à la banque.
