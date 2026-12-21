import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import {
  TransmitCaseInput,
  PayInvestigationFeeInput,
  IssueAcknowledgmentInput,
  SubmitInvestigationReportInput,
  AddRecoveryActionInput
} from './recovery.schemas.js';
import { NotFoundError, BadRequestError } from '../../common/errors/app-error.js';
import { assertValidMagicBytes } from '../../common/utils/file-security.js';
import { RecoveryStatus, DocumentType, FeeStatus, InvestigationStatus } from '@prisma/client';

export const MANDATE_TEMPLATE_TEXT = `================================================================================
          MANDAT EXCLUSIF DE RECOUVREMENT DE CRÉANCES ET DE DÉPISTAGE
              GFASC INC. · DÉPARTEMENT CONTENTIEUX & RISQUES
================================================================================

ENTRE LES SOUSSIGNÉS :

L'ÉTABLISSEMENT BANCAIRE MANDANT :
Raison sociale : [Nom de l'Établissement Bancaire]
Code Établissement / SWIFT : [Code Établissement]
Représenté par : [Nom et Fonction du Représentant Légal]
Adresse du Siège : [Adresse Complète de la Banque]

ET LE MANDATAIRE :
GFASC INC. (Global Financial Authentication Services)
Société d'investigation financière et de recouvrement amiable & judiciaire

ARTICLE 1 — OBJET DU MANDAT
Le Mandant confie à GFASC Inc., qui l'accepte, mandat exclusif de :
1. Mener toutes investigations de dépistage (skip-tracing), localisation physique,
   identification d'employeur et de patrimoine du débiteur désigné.
2. Exercer toutes démarches amiables, relances, négociations de protocoles d'apurement
   et encaissement des créances impayées au nom et pour le compte du Mandant.
3. Représenter le Mandant dans la phase préparatoire aux actions judiciaires conservatoires.

ARTICLE 2 — DÉSIGNATION DE LA CRÉANCE ET DU DÉBITEUR
Nom et Prénoms du Débiteur : [Nom du Débiteur]
Numéro de Compte Débiteur : [N° de Compte]
Identifiant National / CIN : [N° CIN / Passeport]
Montant Principal Dû : [Montant] [Devise]
Date d'Arrêté du Solde : [Date]

ARTICLE 3 — PIÈCES TRANSMISES AU MANDATAIRE
1. Copie de la Convention de crédit d'origine ou ouverture de compte.
2. Historique complet des mouvements du compte jusqu'au défaut de paiement.
3. Copies des diverses relances, mises en demeure et sommations préalables.
4. Procès-verbal d'arrêté du solde exigible.
5. Tous autres titres de garantie disponibles.
`;

export class RecoveryService {
  getMandateTemplate() {
    return MANDATE_TEMPLATE_TEXT;
  }

  /**
   * Sauvegarde physique d'une pièce de recouvrement sur disque avec empreinte SHA-256
   */
  async saveAttachmentFile(file: Express.Multer.File, docType: string, actorEmail?: string) {
    assertValidMagicBytes(file.buffer, file.mimetype);
    const safeFileName = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    const storageKey = `recovery/${Date.now()}_${safeFileName}`;
    const fullDiskPath = path.resolve(config.uploadDir, storageKey);
    const checksumSha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');

    await fs.promises.mkdir(path.dirname(fullDiskPath), { recursive: true });
    await fs.promises.writeFile(fullDiskPath, file.buffer);

    if (actorEmail) {
      await prisma.auditLog.create({
        data: {
          actorEmail,
          action: 'RECOVERY_ATTACHMENT_UPLOADED',
          entity: 'RecoveryAttachment',
          entityId: storageKey,
          metadata: { fileName: file.originalname, type: docType, checksumSha256 }
        }
      });
    }

    return {
      id: `att-${crypto.randomUUID().slice(0, 8)}`,
      type: docType,
      fileName: file.originalname,
      fileSize: file.size,
      mimeType: file.mimetype,
      storageKey,
      fileUrl: `/uploads/${storageKey}`,
      checksumSha256,
      uploadedAt: new Date().toISOString(),
      status: 'PENDING'
    };
  }

  /**
   * 1. PORTAIL BANQUE : Transmission d'un nouveau dossier avec pièces jointes réelles
   */
  async transmitCase(data: TransmitCaseInput, currentBankId?: string, actorEmail?: string) {
    const bankId = currentBankId || data.bankId;
    if (!bankId) {
      throw new BadRequestError('Identifiant de l’institution bancaire mandante requis.');
    }

    const bank = await prisma.bankInstitution.findUnique({ where: { id: bankId } });
    if (!bank) {
      throw new NotFoundError('Institution bancaire mandante introuvable en base PostgreSQL.');
    }

    const reference = `REC-${new Date().getFullYear()}-${String(crypto.randomInt(1000, 99999))}`;
    const totalDebt = Number(data.principalAmount) + Number(data.interestAmount || 0);

    const recoveryCase = await prisma.recoveryCase.create({
      data: {
        reference,
        bankId: bank.id,
        debtorName: data.debtorName,
        debtorNationalId: data.debtorNationalId,
        debtorAccountNumber: data.debtorAccountNumber,
        debtorPhone: data.debtorPhone || null,
        debtorEmail: data.debtorEmail || null,
        lastKnownAddress: data.lastKnownAddress,
        debtorCity: data.city || null,
        debtorCountry: data.country || bank.country,
        principalAmount: data.principalAmount,
        interestAmount: data.interestAmount || 0,
        totalDebtAmount: totalDebt,
        recoveredAmount: 0,
        currency: data.currency || 'XAF',
        defaultDate: data.defaultDate ? new Date(data.defaultDate) : new Date(),
        status: RecoveryStatus.TRANSMITTED,
        investigation: {
          create: {
            feeAmount: 250,
            feeCurrency: 'CAD',
            feeStatus: FeeStatus.PENDING,
            investigationStatus: InvestigationStatus.NOT_STARTED
          }
        },
        actions: {
          create: {
            actionType: 'TRANSMISSION',
            description: `Dossier de créance de ${totalDebt.toLocaleString()} ${data.currency || 'XAF'} transmis par ${bank.name}.`,
            performedBy: actorEmail || bank.representativeName || bank.name
          }
        }
      }
    });

    if (data.attachments && data.attachments.length > 0) {
      for (const att of data.attachments) {
        let mappedType: DocumentType = DocumentType.OTHER;
        if (att.type === 'MANDATE') mappedType = DocumentType.MANDATE;
        else if (att.type === 'CREDIT_AGREEMENT') mappedType = DocumentType.CREDIT_AGREEMENT;
        else if (att.type === 'ACCOUNT_HISTORY') mappedType = DocumentType.ACCOUNT_HISTORY;
        else if (att.type === 'REMINDER_NOTICE' || att.type === 'REMINDERS') mappedType = DocumentType.REMINDER_NOTICE;
        else if (att.type === 'BALANCE_STATEMENT') mappedType = DocumentType.BALANCE_STATEMENT;

        const storageKey = att.storageKey || `rec/${recoveryCase.reference}/${att.fileName}`;
        const fileUrl = att.fileUrl || (att.storageKey ? `/uploads/${att.storageKey}` : null);

        await prisma.recoveryAttachment.create({
          data: {
            caseId: recoveryCase.id,
            type: mappedType,
            fileName: att.fileName,
            fileSize: att.fileSize || 0,
            mimeType: att.mimeType || 'application/pdf',
            storageKey,
            fileUrl,
            checksumSha256:
              att.checksumSha256 || crypto.createHash('sha256').update(`${att.fileName}-${Date.now()}`).digest('hex'),
            isVerified: false
          }
        });
      }
    }

    return this.getCaseById(recoveryCase.id);
  }

  /**
   * 2. PORTAIL BANQUE : Paiement des frais de dépistage
   */
  async payInvestigationFee(caseId: string, data: PayInvestigationFeeInput) {
    const recoveryCase = await prisma.recoveryCase.findFirst({
      where: { OR: [{ id: caseId }, { reference: caseId }] },
      include: { investigation: true, bank: true }
    });

    if (!recoveryCase) throw new NotFoundError('Dossier de recouvrement introuvable');

    const receiptNumber = `REC-DEP-${new Date().getFullYear()}-${String(crypto.randomInt(10000, 99999))}`;
    const feePaidAt = new Date();

    const updatedInvestigation = await prisma.investigationCase.upsert({
      where: { caseId: recoveryCase.id },
      update: {
        feeStatus: FeeStatus.PAID,
        feePaidAt,
        feeReceiptNumber: receiptNumber,
        investigationStatus: InvestigationStatus.IN_PROGRESS,
        reportNotes: 'Frais de dépistage validés. Recherches de localisation initiées.'
      },
      create: {
        caseId: recoveryCase.id,
        feeAmount: data.amount || 250,
        feeCurrency: data.currency || 'CAD',
        feeStatus: FeeStatus.PAID,
        feePaidAt,
        feeReceiptNumber: receiptNumber,
        investigationStatus: InvestigationStatus.IN_PROGRESS,
        reportNotes: 'Frais de dépistage validés. Recherches de localisation initiées.'
      }
    });

    await prisma.recoveryCase.update({
      where: { id: recoveryCase.id },
      data: { status: RecoveryStatus.INVESTIGATION_IN_PROGRESS }
    });

    await prisma.recoveryAction.create({
      data: {
        caseId: recoveryCase.id,
        actionType: 'INVESTIGATION_PAID',
        description: `Règlement de ${data.amount || 250} ${data.currency || 'CAD'} acquitté (${data.paymentMethod}). Quittance ${receiptNumber}.`,
        performedBy: recoveryCase.bank.name
      }
    });

    return updatedInvestigation;
  }

  /**
   * 3. PORTAIL GFASC : Émission de l'Accusé de Réception formel avec scellement SHA-256
   */
  async issueAcknowledgment(caseId: string, data: IssueAcknowledgmentInput, userId?: string) {
    const recoveryCase = await prisma.recoveryCase.findFirst({
      where: { OR: [{ id: caseId }, { reference: caseId }] },
      include: { attachments: true }
    });

    if (!recoveryCase) throw new NotFoundError('Dossier de recouvrement introuvable');

    let issuedByUser = userId ? await prisma.user.findUnique({ where: { id: userId } }) : null;
    if (!issuedByUser) {
      issuedByUser = await prisma.user.findFirst({
        where: { role: { in: ['GFASC_ADMIN', 'GFASC_OFFICER'] } }
      });
    }
    if (!issuedByUser) {
      throw new NotFoundError('Aucun utilisateur GFASC validateur disponible.');
    }

    const receiptNumber = `AR-REC-${new Date().getFullYear()}-${String(crypto.randomInt(1000, 9999))}`;
    const sealData = `${recoveryCase.reference}:${receiptNumber}:${new Date().toISOString()}:${recoveryCase.debtorNationalId}`;
    const digitalSealHash = crypto.createHash('sha256').update(sealData).digest('hex');

    const acknowledgment = await prisma.acknowledgmentReceipt.upsert({
      where: { caseId: recoveryCase.id },
      update: {
        receiptNumber,
        digitalSealHash,
        remarks:
          data.remarks ||
          'Dossier examiné et jugé conforme. Mandat et pièces justificatives enregistrés aux archives GFASC.'
      },
      create: {
        caseId: recoveryCase.id,
        receiptNumber,
        issuedByUserId: issuedByUser.id,
        digitalSealHash,
        remarks:
          data.remarks ||
          'Dossier examiné et jugé conforme. Mandat et pièces justificatives enregistrés aux archives GFASC.'
      }
    });

    await prisma.recoveryAttachment.updateMany({
      where: { caseId: recoveryCase.id },
      data: { isVerified: true }
    });

    if (recoveryCase.status === RecoveryStatus.TRANSMITTED) {
      await prisma.recoveryCase.update({
        where: { id: recoveryCase.id },
        data: { status: RecoveryStatus.AR_ISSUED }
      });
    }

    await prisma.recoveryAction.create({
      data: {
        caseId: recoveryCase.id,
        actionType: 'AR_EMISSION',
        description: `Accusé de réception émis (${receiptNumber}) avec scellement SHA-256 (${digitalSealHash.slice(0, 16)}…).`,
        performedBy: issuedByUser.fullName
      }
    });

    return {
      receiptNumber: acknowledgment.receiptNumber,
      caseId: recoveryCase.id,
      issuedAt: acknowledgment.issuedAt,
      issuedBy: issuedByUser.fullName,
      digitalSealHash: acknowledgment.digitalSealHash,
      complianceStatus: data.complianceStatus,
      remarks: acknowledgment.remarks
    };
  }

  /**
   * 4. PORTAIL GFASC : Compte rendu du dépistage / localisation du débiteur
   */
  async submitInvestigationReport(caseId: string, data: SubmitInvestigationReportInput, investigatorUserId?: string) {
    const recoveryCase = await prisma.recoveryCase.findFirst({
      where: { OR: [{ id: caseId }, { reference: caseId }] }
    });

    if (!recoveryCase) throw new NotFoundError('Dossier de recouvrement introuvable');

    const statusVal = data.investigationStatus || data.status || 'LOCATED';
    let mappedStatus: InvestigationStatus = InvestigationStatus.IN_PROGRESS;
    if (statusVal === 'LOCATED') mappedStatus = InvestigationStatus.LOCATED;
    else if (statusVal === 'UNTRACEABLE') mappedStatus = InvestigationStatus.UNTRACEABLE;
    else if (statusVal === 'COMPLETED') mappedStatus = InvestigationStatus.COMPLETED;

    const reportIssuedAt = new Date();
    const investigatorUser = investigatorUserId
      ? await prisma.user.findUnique({ where: { id: investigatorUserId } })
      : null;

    const updated = await prisma.investigationCase.upsert({
      where: { caseId: recoveryCase.id },
      update: {
        investigationStatus: mappedStatus,
        investigatorId: investigatorUser?.id || undefined,
        locatedAddress: data.locatedAddress,
        locatedCity: data.locatedCity,
        locatedCoordinates: data.locatedCoordinates,
        locatedPhone: data.locatedPhone,
        currentEmployer: data.currentEmployer,
        confidenceScore: data.confidenceScore,
        reportNotes: data.reportSummary,
        reportIssuedAt
      },
      create: {
        caseId: recoveryCase.id,
        feeAmount: 250,
        feeCurrency: 'CAD',
        feeStatus: FeeStatus.PAID,
        investigatorId: investigatorUser?.id || null,
        investigationStatus: mappedStatus,
        locatedAddress: data.locatedAddress,
        locatedCity: data.locatedCity,
        locatedCoordinates: data.locatedCoordinates,
        locatedPhone: data.locatedPhone,
        currentEmployer: data.currentEmployer,
        confidenceScore: data.confidenceScore,
        reportNotes: data.reportSummary,
        reportIssuedAt
      }
    });

    if (mappedStatus === InvestigationStatus.LOCATED) {
      await prisma.recoveryCase.update({
        where: { id: recoveryCase.id },
        data: { status: RecoveryStatus.DEBTOR_LOCATED }
      });
    }

    const agentName = data.investigatorName || investigatorUser?.fullName || 'Enquêteur GFASC';
    await prisma.recoveryAction.create({
      data: {
        caseId: recoveryCase.id,
        actionType: 'DEBTOR_LOCATED',
        description: `Débiteur localisé à ${data.locatedCity || 'ville confirmée'} (${data.locatedAddress || 'adresse confirmée'}). Score : ${data.confidenceScore}%.`,
        performedBy: agentName
      }
    });

    return updated;
  }

  /**
   * 5. PORTAIL GFASC : Journal des actions de recouvrement & encaissements
   */
  async addRecoveryAction(caseId: string, data: AddRecoveryActionInput, userId?: string) {
    const recoveryCase = await prisma.recoveryCase.findFirst({
      where: { OR: [{ id: caseId }, { reference: caseId }] }
    });

    if (!recoveryCase) throw new NotFoundError('Dossier de recouvrement introuvable');

    const collected = Number(data.amountCollected || 0);

    await prisma.recoveryAction.create({
      data: {
        caseId: recoveryCase.id,
        actionType: data.actionType || data.type || 'NOTE',
        description: data.description,
        amountCollected: collected > 0 ? collected : null,
        performedBy: data.performedBy,
        userId: userId || null
      }
    });

    const updateData: any = {};
    if (collected > 0) {
      const newRecovered = Number(recoveryCase.recoveredAmount) + collected;
      updateData.recoveredAmount = newRecovered;
      updateData.status =
        newRecovered >= Number(recoveryCase.totalDebtAmount)
          ? RecoveryStatus.RECOVERED_FULL
          : RecoveryStatus.RECOVERED_PARTIAL;
    }

    if (data.newStage) {
      const stageMap: Record<string, RecoveryStatus> = {
        AMIABLE_NEGOTIATION: RecoveryStatus.AMIABLE_NEGOTIATION,
        PAYMENT_PLAN_ACTIVE: RecoveryStatus.PAYMENT_PLAN_ACTIVE,
        PAYMENT_PLAN: RecoveryStatus.PAYMENT_PLAN_ACTIVE,
        LEGAL_ACTION: RecoveryStatus.LEGAL_ACTION,
        CLOSED_UNCOLLECTIBLE: RecoveryStatus.CLOSED_UNCOLLECTIBLE,
        CLOSED: RecoveryStatus.CLOSED_UNCOLLECTIBLE
      };
      if (stageMap[data.newStage]) {
        updateData.status = stageMap[data.newStage];
      }
    }

    if (Object.keys(updateData).length > 0) {
      await prisma.recoveryCase.update({
        where: { id: recoveryCase.id },
        data: updateData
      });
    }

    return this.getCaseById(recoveryCase.id);
  }

  async listCases(bankId?: string) {
    const where: any = {};
    if (bankId) where.bankId = bankId;

    const cases = await prisma.recoveryCase.findMany({
      where,
      include: {
        bank: true,
        attachments: true,
        investigation: { include: { investigator: true } },
        acknowledgment: { include: { issuedByUser: true } },
        actions: { orderBy: { actionDate: 'desc' } }
      },
      orderBy: { createdAt: 'desc' }
    });

    return cases.map(c => this.formatCaseForResponse(c));
  }

  async getCaseById(idOrRef: string, restrictBankId?: string) {
    const where: any = { OR: [{ id: idOrRef }, { reference: idOrRef }] };
    if (restrictBankId) where.bankId = restrictBankId;

    const c = await prisma.recoveryCase.findFirst({
      where,
      include: {
        bank: true,
        attachments: true,
        investigation: { include: { investigator: true } },
        acknowledgment: { include: { issuedByUser: true } },
        actions: { orderBy: { actionDate: 'desc' } }
      }
    });

    if (!c) throw new NotFoundError('Dossier de recouvrement introuvable');
    return this.formatCaseForResponse(c);
  }

  private formatCaseForResponse(c: any) {
    const totalDebt = Number(c.totalDebtAmount);
    const recovered = Number(c.recoveredAmount);
    const remaining = Math.max(0, totalDebt - recovered);
    const recoveryRate = totalDebt > 0 ? Number(((recovered / totalDebt) * 100).toFixed(1)) : 0;

    const stageMap: Record<RecoveryStatus, string> = {
      TRANSMITTED: 'TRANSMITTED',
      AR_ISSUED: 'AR_ISSUED',
      FEE_PENDING: 'TRANSMITTED',
      INVESTIGATION_IN_PROGRESS: 'INVESTIGATION',
      DEBTOR_LOCATED: 'DEBTOR_LOCATED',
      AMIABLE_NEGOTIATION: 'AMIABLE',
      PAYMENT_PLAN_ACTIVE: 'PAYMENT_PLAN',
      LEGAL_ACTION: 'LEGAL',
      RECOVERED_FULL: 'CLOSED',
      RECOVERED_PARTIAL: 'PAYMENT_PLAN',
      CLOSED_UNCOLLECTIBLE: 'CLOSED'
    };

    return {
      id: c.id,
      reference: c.reference,
      bankId: c.bankId,
      bankName: c.bank?.name || 'Banque Mandante',
      debtor: {
        fullName: c.debtorName,
        nationalId: c.debtorNationalId,
        accountNumber: c.debtorAccountNumber,
        phone: c.debtorPhone || '',
        email: c.debtorEmail || '',
        lastKnownAddress: c.lastKnownAddress,
        city: c.debtorCity || '',
        country: c.debtorCountry || c.bank?.country || ''
      },
      principalAmount: Number(c.principalAmount),
      interestAmount: Number(c.interestAmount),
      totalDebtAmount: totalDebt,
      recoveredAmount: recovered,
      currency: c.currency,
      defaultDate: c.defaultDate ? c.defaultDate.toISOString().split('T')[0] : '',
      submittedAt: c.createdAt.toISOString(),
      stage: stageMap[c.status as RecoveryStatus] || 'TRANSMITTED',
      status: c.status,
      attachments: c.attachments.map((a: any) => ({
        id: a.id,
        type: a.type,
        fileName: a.fileName,
        fileSize: a.fileSize,
        mimeType: a.mimeType,
        fileUrl: a.fileUrl || (a.storageKey ? `/uploads/${a.storageKey}` : undefined),
        checksumSha256: a.checksumSha256,
        uploadedAt: a.uploadedAt.toISOString(),
        status: a.isVerified ? 'VERIFIED' : 'PENDING'
      })),
      investigation: c.investigation
        ? {
            feeAmount: Number(c.investigation.feeAmount),
            feeCurrency: c.investigation.feeCurrency,
            feeStatus: c.investigation.feeStatus,
            feePaidAt: c.investigation.feePaidAt ? c.investigation.feePaidAt.toISOString() : undefined,
            receiptNumber: c.investigation.feeReceiptNumber || undefined,
            paymentMethod: 'PARTNER_ACCOUNT',
            status: c.investigation.investigationStatus,
            locatedAddress: c.investigation.locatedAddress || undefined,
            locatedCity: c.investigation.locatedCity || undefined,
            locatedCoordinates: c.investigation.locatedCoordinates || undefined,
            locatedPhone: c.investigation.locatedPhone || undefined,
            currentEmployer: c.investigation.currentEmployer || undefined,
            confidenceScore: c.investigation.confidenceScore || undefined,
            reportSummary: c.investigation.reportNotes || undefined,
            reportIssuedAt: c.investigation.reportIssuedAt ? c.investigation.reportIssuedAt.toISOString() : undefined,
            investigatorName: c.investigation.investigator?.fullName || undefined
          }
        : {
            feeAmount: 250,
            feeCurrency: 'CAD',
            feeStatus: 'PENDING',
            status: 'PENDING_PAYMENT'
          },
      acknowledgment: c.acknowledgment
        ? {
            receiptNumber: c.acknowledgment.receiptNumber,
            issuedAt: c.acknowledgment.issuedAt.toISOString(),
            issuedBy: c.acknowledgment.issuedByUser?.fullName || 'Direction Contentieux GFASC',
            digitalSealHash: c.acknowledgment.digitalSealHash,
            complianceStatus: 'FULL_COMPLIANCE',
            verifiedAttachments: c.attachments.map((a: any) => a.type),
            remarks: c.acknowledgment.remarks || ''
          }
        : undefined,
      actions: c.actions.map((act: any) => ({
        id: act.id,
        date: act.actionDate.toISOString(),
        type: act.actionType,
        title:
          act.actionType === 'TRANSMISSION'
            ? 'Transmission du dossier'
            : act.actionType === 'AR_EMISSION'
              ? 'Émission de l’Accusé de Réception'
              : act.actionType === 'INVESTIGATION_PAID'
                ? 'Paiement des frais de dépistage'
                : act.actionType === 'DEBTOR_LOCATED'
                  ? 'Débiteur localisé'
                  : act.actionType === 'COLLECTED_PAYMENT'
                    ? 'Encaissement effectué'
                    : 'Action de recouvrement',
        description: act.description,
        performedBy: act.performedBy,
        ...(act.amountCollected ? { amountCollected: Number(act.amountCollected) } : {})
      })),
      report: {
        reportNumber: `RAP-${c.reference}`,
        period: new Date(c.updatedAt).toLocaleDateString('fr-FR', { month: 'long', year: 'numeric' }),
        totalDebt,
        recoveredAmount: recovered,
        remainingBalance: remaining,
        recoveryRate,
        currentStage: stageMap[c.status as RecoveryStatus] || 'TRANSMITTED',
        nextAction:
          recovered >= totalDebt
            ? 'Créance entièrement soldée.'
            : c.investigation?.investigationStatus === 'LOCATED'
              ? 'Négociation du plan d’apurement amiable.'
              : 'Enquête de dépistage et de localisation en cours.',
        lastUpdated: c.updatedAt.toISOString()
      }
    };
  }
}

export const recoveryService = new RecoveryService();
