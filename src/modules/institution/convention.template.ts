import crypto from 'crypto';

export interface ConventionArticle {
  number: number;
  titleFr: string;
  titleEn: string;
  bodyFr: string;
  bodyEn: string;
}

export interface ConventionBankInput {
  id: string;
  code: string;
  name: string;
  country: string;
  swiftCode?: string | null;
  licenseNumber?: string | null;
  regulatorAuthority?: string | null;
  hqAddress?: string | null;
  representativeName?: string | null;
  representativeTitle?: string | null;
  representativeEmail?: string | null;
  kybReference?: string | null;
  status: string;
  reviewedAt?: Date | string | null;
  createdAt?: Date | string | null;
}

export interface ConventionAcceptanceRecord {
  signed: boolean;
  signedAt?: string;
  signatoryName?: string;
  signatoryTitle?: string;
  city?: string;
  signedByEmail?: string;
  sealHash?: string;
}

export function buildBankConventionDocument(
  bank: ConventionBankInput,
  acceptance?: ConventionAcceptanceRecord | null
) {
  const effectiveDate = bank.reviewedAt
    ? new Date(bank.reviewedAt)
    : bank.createdAt
      ? new Date(bank.createdAt)
      : new Date();
  const year = effectiveDate.getFullYear();
  const conventionRef = `CONV-GFASC-${year}-${bank.code.toUpperCase()}`;

  const bankLegalName = bank.name;
  const bankAddress = bank.hqAddress || `Siège social — ${bank.country}`;
  const bankLicense = bank.licenseNumber || 'En cours de référencement réglementaire';
  const bankSwift = bank.swiftCode || '—';

  const articles: ConventionArticle[] = [
    {
      number: 1,
      titleFr: 'PRÉAMBULE',
      titleEn: 'RECITALS',
      bodyFr:
        'CONSIDÉRANT que GFASC Inc. est une société spécialisée dans la vérification, la confirmation et la certification de la capacité financière de candidats à l’immigration, aux études internationales et à la mobilité internationale ;\n' +
        'CONSIDÉRANT que l’Institution Financière partenaire émet des documents bancaires (relevés de compte, attestations de solde, confirmations de dépôts) pour ses clients ;\n' +
        'CONSIDÉRANT que les parties souhaitent établir un cadre formel, sécurisé et confidentiel de collaboration aux fins de lutte contre la fraude documentaire et d’authentification officielle des documents bancaires ;\n' +
        'LES PARTIES CONVIENNENT DE CE QUI SUIT :',
      bodyEn:
        'WHEREAS GFASC Inc. is a company specialized in the verification, confirmation, and certification of financial capacity for immigration, international study, and global mobility applicants;\n' +
        'WHEREAS the Partner Financial Institution issues banking documents (bank statements, balance certificates, deposit confirmations) for its clients;\n' +
        'WHEREAS the parties wish to establish a formal, secure, and confidential framework of cooperation to combat document fraud and ensure official authentication of banking documents;\n' +
        'NOW THEREFORE, THE PARTIES AGREE AS FOLLOWS:'
    },
    {
      number: 2,
      titleFr: 'OBJET',
      titleEn: 'PURPOSE',
      bodyFr:
        'La présente Convention a pour objet de définir les modalités par lesquelles GFASC Inc. peut solliciter et obtenir de l’Institution Financière partenaire la confirmation officielle de l’authenticité des documents bancaires présentés par des candidats ayant préalablement signé une autorisation écrite (Mandat de Vérification Financière).',
      bodyEn:
        'The purpose of this Agreement is to define the terms and conditions under which GFASC Inc. may request and obtain from the Partner Financial Institution official confirmation of the authenticity of banking documents submitted by applicants who have previously signed a written authorization (Financial Verification Mandate).'
    },
    {
      number: 3,
      titleFr: 'MODALITÉS DE COLLABORATION',
      titleEn: 'OPERATIONAL COOPERATION',
      bodyFr:
        '1. GFASC Inc. transmet à l’Institution Financière, via son portail bancaire chiffré dédié, une demande officielle accompagnée du mandat signé par le client ainsi que des pièces justificatives soumises (relevés 6 mois, attestation de solde, RIB/IBAN).\n' +
        '2. L’Institution Financière vérifie l’authenticité de chaque pièce issue de ses livres, l’exactitude du solde disponible et l’absence de gage ou de blocage, puis émet une Lettre de Confirmation Bancaire (BCL) scellée numériquement.\n' +
        '3. La collaboration s’étend également, sur mandat spécifique de la banque, aux opérations de dépistage (skip-tracing) et de recouvrement amiable ou précontentieux de créances bancaires en souffrance via le module dédié GFASC.',
      bodyEn:
        '1. GFASC Inc. transmits to the Financial Institution, through its dedicated encrypted banking portal, an official verification request accompanied by the client-signed mandate and submitted documents (6-month statements, balance certificate, account details).\n' +
        '2. The Financial Institution authenticates each document issued from its records, verifies the available balance and absence of liens or holds, and issues a digitally sealed Bank Confirmation Letter (BCL).\n' +
        '3. Cooperation also extends, under specific bank mandate, to debtor skip-tracing and amicable or pre-litigation recovery of delinquent banking receivables via the dedicated GFASC Recovery module.'
    },
    {
      number: 4,
      titleFr: 'DILIGENCE ET DÉLAIS DE RÉPONSE',
      titleEn: 'DUE DILIGENCE AND RESPONSE TIME',
      bodyFr:
        'L’Institution Financière s’engage à traiter les demandes d’authentification documentaire et de confirmation bancaire avec diligence et dans un délai indicatif maximal de quarante-huit (48) heures ouvrables à compter de la réception complète du dossier sur le portail sécurisé GFASC.',
      bodyEn:
        'The Financial Institution undertakes to process document authentication and bank confirmation requests diligently and within an indicative maximum timeframe of forty-eight (48) business hours from receipt of the complete file on the secure GFASC portal.'
    },
    {
      number: 5,
      titleFr: 'CONFIDENTIALITÉ',
      titleEn: 'CONFIDENTIALITY',
      bodyFr:
        'Les Parties s’engagent à maintenir la plus stricte confidentialité sur l’ensemble des données personnelles, pièces bancaires, mandats, soldes et échanges traités dans le cadre de la présente Convention, dans le respect des lois applicables en matière de secret bancaire, de protection des données personnelles et de lutte contre le blanchiment de capitaux et le financement du terrorisme (LBC/FT).',
      bodyEn:
        'The Parties undertake to maintain strict confidentiality over all personal data, banking records, mandates, balances, and communications processed under this Agreement, in compliance with applicable laws governing banking secrecy, personal data protection, and Anti-Money Laundering / Counter-Terrorism Financing (AML/CFT).'
    },
    {
      number: 6,
      titleFr: 'DROIT D’AUDIT',
      titleEn: 'RIGHT OF AUDIT',
      bodyFr:
        'Chaque Partie reconnaît à l’autre le droit de vérifier, sur préavis raisonnable et dans le strict respect du secret bancaire, le respect des procédures de sécurité, de traçabilité (journaux d’audit immuables et empreintes cryptographiques SHA-256) et de conformité prévues par la présente Convention.',
      bodyEn:
        'Each Party grants the other the right to verify, upon reasonable notice and in strict compliance with banking secrecy, adherence to security procedures, traceability (immutable audit logs and SHA-256 cryptographic fingerprints), and compliance standards set forth in this Agreement.'
    },
    {
      number: 7,
      titleFr: 'CONTREPARTIE FINANCIÈRE',
      titleEn: 'FINANCIAL CONSIDERATION',
      bodyFr:
        'En contrepartie des services de vérification fournis par l’Institution Financière, les Parties conviennent qu’une contrepartie financière (25 $ CAD ou son équivalent en devise locale) pourra être versée selon des modalités définies d’un commun accord avec le candidat dans le mandat d’autorisation bancaire que ce dernier fournira via la plateforme GFASC.',
      bodyEn:
        'In consideration of the verification services provided by the Financial Institution, the Parties agree that financial compensation (CAD $25.00 or its equivalent in the account currency) may be paid in accordance with terms and conditions mutually agreed upon with the applicant and set out in the authorization mandate submitted by the applicant through the GFASC platform.'
    },
    {
      number: 8,
      titleFr: 'CAS DE FRAUDE',
      titleEn: 'CASE OF FRAUD',
      bodyFr:
        'En cas de détection d’un document falsifié, altéré, usurpé ou non conforme aux écritures de l’Institution Financière, celle-ci s’engage à signaler immédiatement l’anomalie sur le portail GFASC (« Signaler anomalie / Faux ») afin que GFASC Inc. procède au blocage immédiat du dossier, à l’alerte conformité et, le cas échéant, à la conservation des preuves techniques horodatées.',
      bodyEn:
        'In the event a forged, altered, misrepresented, or non-conforming document is detected against the Financial Institution’s records, the Institution undertakes to immediately flag the anomaly on the GFASC portal ("Flag Anomaly / Forgery") so that GFASC Inc. can immediately halt the application, trigger a compliance alert, and preserve timestamped technical evidence.'
    },
    {
      number: 9,
      titleFr: 'LIMITATION DE RESPONSABILITÉ',
      titleEn: 'LIMITATION OF LIABILITY',
      bodyFr:
        'La responsabilité de chaque Partie est limitée aux dommages directs résultant d’une faute lourde, d’une négligence caractérisée ou d’un manquement intentionnel à ses obligations contractuelles. GFASC Inc. certifie exclusivement l’authenticité bancaire constatée à la date de vérification et n’intervient en aucun cas dans la décision souveraine des autorités d’immigration ou établissements académiques.',
      bodyEn:
        'Each Party’s liability shall be limited to direct damages resulting from gross negligence, willful misconduct, or intentional breach of contractual obligations. GFASC Inc. certifies solely the banking authenticity confirmed on the verification date and plays no role in the sovereign decisions of immigration authorities or academic institutions.'
    },
    {
      number: 10,
      titleFr: 'DURÉE ET RÉSILIATION',
      titleEn: 'TERM AND TERMINATION',
      bodyFr:
        'La présente convention entre en vigueur à la date de la dernière signature apposée par les Parties pour une durée initiale de deux (2) années, renouvelable par tacite reconduction, sauf dénonciation par l’une des Parties avec un préavis écrit de trente (30) jours calendaires.',
      bodyEn:
        'This Agreement shall enter into force on the date of the last signature for an initial term of two (2) years, renewable by tacit renewal unless terminated upon thirty (30) calendar days written notice.'
    },
    {
      number: 11,
      titleFr: 'SIGNATURES ET FORCE PROBANTE',
      titleEn: 'SIGNATURES AND EVIDENTIARY VALUE',
      bodyFr:
        'La présente Convention est établie en version bilingue français/anglais faisant également foi. Son acceptation et sa contresignature électronique sur le portail sécurisé GFASC Inc., assorties d’un scellement cryptographique SHA-256 et d’un horodatage immuable en journal d’audit, valent signature originale engageant les deux Parties.',
      bodyEn:
        'This Agreement is executed in bilingual French/English versions, both texts being equally authentic. Its electronic acceptance and countersignature on the secure GFASC Inc. portal, backed by a SHA-256 cryptographic seal and immutable audit-log timestamp, shall constitute an original binding signature of both Parties.'
    }
  ];

  const payloadForHash = [
    conventionRef,
    bank.id,
    bankLegalName,
    bankLicense,
    bankSwift,
    articles.map(a => `${a.number}:${a.titleFr}`).join('|')
  ].join('::');

  const contractHash =
    'SHA256-' +
    crypto.createHash('sha256').update(payloadForHash).digest('hex').slice(0, 20).toUpperCase();

  return {
    conventionRef,
    version: 'GFASC-CONV-2026.1',
    effectiveDate: effectiveDate.toISOString(),
    contractHash,
    gfascParty: {
      legalName: 'GFASC – Global Financial Authentication Services Canada Inc.',
      jurisdiction: 'Canada (Federal Incorporation)',
      address: 'Bathurst, Nouveau-Brunswick, Canada',
      representativeName: 'Direction Conformité & Partenariats Bancaires',
      representativeTitle: 'GFASC Inc. — Autorité de Certification Financière',
      email: 'verification@gfasc.ca'
    },
    bankParty: {
      id: bank.id,
      code: bank.code,
      legalName: bankLegalName,
      country: bank.country,
      hqAddress: bankAddress,
      licenseNumber: bankLicense,
      regulatorAuthority: bank.regulatorAuthority || '—',
      swiftCode: bankSwift,
      kybReference: bank.kybReference || bank.code,
      representativeName: bank.representativeName || 'Représentant Légal',
      representativeTitle: bank.representativeTitle || 'Direction Conformité',
      representativeEmail: bank.representativeEmail || '—',
      status: bank.status
    },
    articles,
    acceptance: acceptance || { signed: false }
  };
}
