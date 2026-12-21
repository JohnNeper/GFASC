import { PrismaClient, UserRole, RecoveryStatus, DocumentType, FeeStatus, InvestigationStatus } from '@prisma/client';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

async function main() {
  console.log('🌱 Démarrage du seed de la base de données GFASS...');

  const hashedPassword = await bcrypt.hash('MotDePasseFort2026!', 10);

  // 1. Banques partenaires
  const banksData = [
    { id: 'b1', code: 'BA-CM', name: 'Banque Atlantique', country: 'CM', swiftCode: 'BATLCMCX' },
    { id: 'b2', code: 'ECO-CM', name: 'Ecobank Cameroun', country: 'CM', swiftCode: 'ECOBCMCX' },
    { id: 'b3', code: 'SG-SN', name: 'Société Générale Sénégal', country: 'SN', swiftCode: 'SGGBSNDA' },
    { id: 'b4', code: 'RBC-CA', name: 'Royal Bank of Canada', country: 'CA', swiftCode: 'ROYCCAT2' },
    { id: 'b5', code: 'BMO-CA', name: 'Bank of Montreal', country: 'CA', swiftCode: 'BOFMCAM2' },
    { id: 'b6', code: 'AWB-MA', name: 'Attijariwafa bank', country: 'MA', swiftCode: 'BCMAMAMC' },
  ];

  for (const b of banksData) {
    await prisma.bankInstitution.upsert({
      where: { id: b.id },
      update: { name: b.name, country: b.country, swiftCode: b.swiftCode },
      create: b,
    });
  }
  console.log('✅ Banques partenaires synchronisées');

  // 2. Utilisateurs de test pour chaque portail
  const usersData = [
    {
      id: 'usr-cand-1',
      email: 'candidate@demo.gfasc.ca',
      fullName: 'Alexandre Moreau',
      role: UserRole.CANDIDATE,
      bankId: null,
    },
    {
      id: 'usr-bank-1',
      email: 'bank@demo.gfasc.ca',
      fullName: 'Camille Martin',
      role: UserRole.BANK_AGENT,
      bankId: 'b1',
    },
    {
      id: 'usr-bank-2',
      email: 'agent.banque@atlantique.cm',
      fullName: 'Gérard Nguema',
      role: UserRole.BANK_AGENT,
      bankId: 'b1',
    },
    {
      id: 'usr-admin-main',
      email: 'admin@gfasc.ca',
      fullName: 'Administrateur Principal GFASC',
      role: UserRole.GFASC_ADMIN,
      bankId: null,
    },
    {
      id: 'usr-admin-1',
      email: 'admin@demo.gfasc.ca',
      fullName: 'Sophie Bernard',
      role: UserRole.GFASC_ADMIN,
      bankId: null,
    },
    {
      id: 'usr-officer-1',
      email: 'officer@demo.gfasc.ca',
      fullName: 'Paul Atangana',
      role: UserRole.GFASC_OFFICER,
      bankId: null,
    },
    {
      id: 'usr-investigator-1',
      email: 'investigator@demo.gfasc.ca',
      fullName: 'Serge Mbarga',
      role: UserRole.INVESTIGATOR,
      bankId: null,
    },
  ];

  for (const u of usersData) {
    await prisma.user.upsert({
      where: { email: u.email },
      update: { fullName: u.fullName, role: u.role, bankId: u.bankId, password: hashedPassword },
      create: { ...u, password: hashedPassword },
    });
  }
  console.log('✅ Utilisateurs de démonstration créés');

  // 3. Profil candidat par défaut
  await prisma.candidateProfile.upsert({
    where: { userId: 'usr-cand-1' },
    update: {},
    create: {
      userId: 'usr-cand-1',
      reference: 'CA-NB-2026-48291',
      firstName: 'Alexandre',
      lastName: 'Moreau',
      dateOfBirth: new Date('1993-05-18'),
      nationality: 'CM',
      residenceCountry: 'CM',
      phone: '+237 690 00 11 22',
      isEmailVerified: true,
      currentStep: 4,
    },
  });

  // 4. Dossiers de Recouvrement Initiaux
  // Dossier 1 : M. Jean-Pierre Manga
  const case1 = await prisma.recoveryCase.upsert({
    where: { reference: 'REC-2026-0081' },
    update: {},
    create: {
      id: 'rec-case-1',
      reference: 'REC-2026-0081',
      bankId: 'b1',
      debtorName: 'Jean-Pierre Manga',
      debtorNationalId: '104928491',
      debtorAccountNumber: '00248-109482910-44',
      debtorPhone: '+237 699 00 11 22',
      debtorEmail: 'jp.manga@netmail.cm',
      lastKnownAddress: 'Quartier Bastos, Rue 1.042, Yaoundé',
      principalAmount: 15000000,
      interestAmount: 1850000,
      totalDebtAmount: 16850000,
      recoveredAmount: 4500000,
      currency: 'XAF',
      defaultDate: new Date('2025-11-15'),
      status: RecoveryStatus.PAYMENT_PLAN_ACTIVE,
    },
  });

  // Pièces jointes Dossier 1
  const atts1 = [
    { id: 'att-1', type: DocumentType.MANDATE, fileName: 'Mandat_Recouvrement_Signe_BA.pdf', fileSize: 420000, mimeType: 'application/pdf', storageKey: 'rec/m1.pdf', isVerified: true },
    { id: 'att-2', type: DocumentType.CREDIT_AGREEMENT, fileName: 'Convention_Credit_Facilite_15M.pdf', fileSize: 1850000, mimeType: 'application/pdf', storageKey: 'rec/c1.pdf', isVerified: true },
    { id: 'att-3', type: DocumentType.ACCOUNT_HISTORY, fileName: 'Releve_Historique_Compte_2024_2025.pdf', fileSize: 3200000, mimeType: 'application/pdf', storageKey: 'rec/h1.pdf', isVerified: true },
    { id: 'att-4', type: DocumentType.REMINDER_NOTICE, fileName: 'Sommations_Et_Mises_En_Demeure_Huissier.pdf', fileSize: 890000, mimeType: 'application/pdf', storageKey: 'rec/r1.pdf', isVerified: true },
    { id: 'att-5', type: DocumentType.BALANCE_STATEMENT, fileName: 'PV_Arrete_Definitif_Solde_Certifie.pdf', fileSize: 620000, mimeType: 'application/pdf', storageKey: 'rec/pv1.pdf', isVerified: true },
    { id: 'att-6', type: DocumentType.OTHER, fileName: 'Engagement_Caution_Personnelle.pdf', fileSize: 350000, mimeType: 'application/pdf', storageKey: 'rec/o1.pdf', isVerified: true },
  ];

  for (const a of atts1) {
    await prisma.recoveryAttachment.upsert({
      where: { id: a.id },
      update: {},
      create: {
        ...a,
        caseId: case1.id,
        checksumSha256: '9f834ecba9018471289feea3821049281048bcae918230192847102948102948',
      },
    });
  }

  // Investigation Dossier 1
  await prisma.investigationCase.upsert({
    where: { caseId: case1.id },
    update: {},
    create: {
      caseId: case1.id,
      feeAmount: 250,
      feeCurrency: 'CAD',
      feeStatus: FeeStatus.PAID,
      feePaidAt: new Date('2026-09-13T14:20:00Z'),
      feeReceiptNumber: 'REC-DEP-2026-00412',
      investigationStatus: InvestigationStatus.LOCATED,
      investigatorId: 'usr-investigator-1',
      locatedAddress: 'Villa 14, Rue 1.842, Quartier Santa Barbara',
      locatedCity: 'Yaoundé',
      locatedCoordinates: '3.8841° N, 11.5124° E',
      locatedPhone: '+237 677 88 99 00',
      currentEmployer: 'Cameroun BTP Consulting (Directeur Projets)',
      confidenceScore: 96,
      reportNotes: 'Débiteur formellement localisé à sa nouvelle résidence principale suite à filature et recoupement des registres employeur. Présence physique confirmée.',
      reportIssuedAt: new Date('2026-09-20T16:00:00Z'),
    },
  });

  // Accusé de Réception Dossier 1
  await prisma.acknowledgmentReceipt.upsert({
    where: { caseId: case1.id },
    update: {},
    create: {
      receiptNumber: 'AR-REC-2026-00084',
      caseId: case1.id,
      issuedByUserId: 'usr-officer-1',
      digitalSealHash: 'a7c93e4b1029df834e92bb012489eac8927189a01fbca408129eac781290bb34',
      remarks: 'Dossier complet. Mandat de recouvrement signé et 5 pièces justificatives certifiées conformes aux exigences d\'admissibilité.',
    },
  });

  // Actions Dossier 1
  await prisma.recoveryAction.createMany({
    data: [
      { caseId: case1.id, actionType: 'TRANSMISSION', description: 'Dossier transmis par Banque Atlantique avec mandat et pièces justificatives complètes.', performedBy: 'Camille Martin (Agent Banque)' },
      { caseId: case1.id, actionType: 'AR_EMISSION', description: 'Accusé de réception formel AR-REC-2026-00084 émis avec scellement SHA-256.', performedBy: 'Paul Atangana (GFASC)' },
      { caseId: case1.id, actionType: 'INVESTIGATION_PAID', description: 'Frais de dépistage de 250 CAD acquittés par débit du compte partenaire Banque Atlantique.', performedBy: 'Système Facturation Banque' },
      { caseId: case1.id, actionType: 'DEBTOR_LOCATED', description: 'Débiteur localisé avec certitude à 96% à Santa Barbara Yaoundé.', performedBy: 'Serge Mbarga (Enquêteur GFASC)' },
      { caseId: case1.id, actionType: 'FIELD_VISIT', description: 'Entretien amiable avec M. Manga à son bureau. Reconnaissance expresse de dette.', performedBy: 'Cabinet GFASC Contentieux' },
      { caseId: case1.id, actionType: 'PAYMENT_AGREEMENT', description: 'Protocole d’apurement échelonné sur 6 mois avec paiement d’un acompte immédiat.', performedBy: 'Paul Atangana (Négociateur GFASC)' },
      { caseId: case1.id, actionType: 'COLLECTED_PAYMENT', description: 'Versement initial de 4.500.000 XAF encaissé.', performedBy: 'Caisse GFASC Recouvrement', amountCollected: 4500000 },
    ],
    skipDuplicates: true,
  });

  // Dossier 2 : Mme Aissatou Oumarou
  const case2 = await prisma.recoveryCase.upsert({
    where: { reference: 'REC-2026-0094' },
    update: {},
    create: {
      id: 'rec-case-2',
      reference: 'REC-2026-0094',
      bankId: 'b2',
      debtorName: 'Aissatou Oumarou',
      debtorNationalId: '093810294',
      debtorAccountNumber: '00310-99482104-12',
      debtorPhone: '+237 655 44 33 22',
      debtorEmail: 'aissatou.oumarou@camnet.cm',
      lastKnownAddress: 'Quartier Bonapriso, Douala',
      principalAmount: 22000000,
      interestAmount: 2400000,
      totalDebtAmount: 24400000,
      recoveredAmount: 0,
      currency: 'XAF',
      defaultDate: new Date('2026-02-10'),
      status: RecoveryStatus.INVESTIGATION_IN_PROGRESS,
    },
  });

  await prisma.investigationCase.upsert({
    where: { caseId: case2.id },
    update: {},
    create: {
      caseId: case2.id,
      feeAmount: 250,
      feeCurrency: 'CAD',
      feeStatus: FeeStatus.PAID,
      feePaidAt: new Date('2026-10-02T11:00:00Z'),
      feeReceiptNumber: 'REC-DEP-2026-00435',
      investigationStatus: InvestigationStatus.IN_PROGRESS,
      investigatorId: 'usr-investigator-1',
      confidenceScore: 70,
      reportNotes: 'Enquête de dépistage en cours d’exécution. Pistes identifiées dans la zone portuaire de Douala et Kribi.',
    },
  });

  await prisma.acknowledgmentReceipt.upsert({
    where: { caseId: case2.id },
    update: {},
    create: {
      receiptNumber: 'AR-REC-2026-00094',
      caseId: case2.id,
      issuedByUserId: 'usr-admin-1',
      digitalSealHash: 'c498a1f893e2b109dcba8472910fa8932cde849102847a9821049bca78210492',
      remarks: 'Dossier validé sans réserve. Frais de dépistage acquittés. Enquête transmise à l’antenne de Douala.',
    },
  });

  // Dossier 3 : M. Marc Nkoa
  await prisma.recoveryCase.upsert({
    where: { reference: 'REC-2026-0102' },
    update: {},
    create: {
      id: 'rec-case-3',
      reference: 'REC-2026-0102',
      bankId: 'b3',
      debtorName: 'Marc Nkoa',
      debtorNationalId: '118290384',
      debtorAccountNumber: '00192-38491029-88',
      debtorPhone: '+237 690 12 34 56',
      debtorEmail: 'm.nkoa@africom.test',
      lastKnownAddress: 'Quartier Omnisports, Yaoundé',
      principalAmount: 8500000,
      interestAmount: 950000,
      totalDebtAmount: 9450000,
      recoveredAmount: 0,
      currency: 'XAF',
      defaultDate: new Date('2026-04-30'),
      status: RecoveryStatus.TRANSMITTED,
      investigation: {
        create: {
          feeAmount: 250,
          feeCurrency: 'CAD',
          feeStatus: FeeStatus.PENDING,
          investigationStatus: InvestigationStatus.NOT_STARTED,
        },
      },
    },
  });

  // 5. Application candidature de démonstration (pour admin)
  await prisma.candidateApplication.upsert({
    where: { reference: 'APP-CV-2026-00001' },
    update: {},
    create: {
      reference: 'APP-CV-2026-00001',
      candidateId: (await prisma.candidateProfile.findFirst({ where: { userId: 'usr-cand-1' } }))!.id,
      holder: 'SELF',
      applicationType: 'Permis d\'études / Study Permit',
      school: 'Université de Moncton (N.-B.)',
      applicantLastName: 'Moreau',
      applicantFirstName: 'Alexandre',
      applicantDateOfBirth: new Date('1993-05-18'),
      applicantPassportNumber: 'CM2938471',
      bankId: 'b1',
      bankName: 'Banque Atlantique',
      accountNumber: '00248-109482910-44',
      fundSource: 'Salaires et Épargne',
      status: 'GFASC_REVIEW',
    }
  });

  console.log('✅ Seed terminé avec succès !');
}

main()
  .catch((e) => {
    console.error('❌ Erreur de seed :', e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
