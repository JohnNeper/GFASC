import { z } from 'zod';

export const transmitCaseSchema = z.object({
  bankId: z.string().optional(),
  debtorName: z.string().min(2, 'Le nom du débiteur est obligatoire'),
  debtorNationalId: z.string().min(2, 'Le numéro d’identification (CIN/Passeport) est requis'),
  debtorAccountNumber: z.string().min(2, 'Le numéro de compte bancaire débiteur est requis'),
  debtorPhone: z.string().optional(),
  debtorEmail: z.string().email().optional().or(z.literal('')),
  lastKnownAddress: z.string().min(2, 'La dernière adresse connue est requise'),
  city: z.string().optional(),
  country: z.string().optional(),
  initialEmployer: z.string().optional(),
  principalAmount: z.number().positive('Le montant en principal doit être positif'),
  interestAmount: z.number().nonnegative().default(0),
  currency: z.string().min(2).default('XAF'),
  defaultDate: z.string().optional(),
  attachments: z.array(
    z.object({
      id: z.string().optional(),
      type: z.enum(['MANDATE', 'CREDIT_AGREEMENT', 'ACCOUNT_HISTORY', 'REMINDER_NOTICE', 'REMINDERS', 'BALANCE_STATEMENT', 'OTHER']),
      fileName: z.string(),
      fileSize: z.number().optional().default(100000),
      mimeType: z.string().optional().default('application/pdf'),
      storageKey: z.string().optional(),
      fileUrl: z.string().optional(),
      checksumSha256: z.string().optional()
    })
  ).optional().default([])
});

export const payInvestigationFeeSchema = z.object({
  paymentMethod: z.string().default('PARTNER_ACCOUNT_DEBIT'),
  amount: z.number().optional().default(250),
  currency: z.string().default('CAD')
});

export const issueAcknowledgmentSchema = z.object({
  complianceStatus: z.enum(['FULL_COMPLIANCE', 'CONDITIONAL', 'REJECTED', 'RESERVATIONS']).default('FULL_COMPLIANCE'),
  remarks: z.string().optional()
});

export const submitInvestigationReportSchema = z.object({
  investigationStatus: z.enum(['LOCATED', 'UNTRACEABLE', 'IN_PROGRESS', 'COMPLETED']).default('LOCATED'),
  status: z.enum(['LOCATED', 'UNTRACEABLE', 'IN_PROGRESS', 'COMPLETED']).optional(),
  locatedAddress: z.string().optional(),
  locatedCity: z.string().optional(),
  locatedCoordinates: z.string().optional(),
  locatedPhone: z.string().optional(),
  currentEmployer: z.string().optional(),
  confidenceScore: z.number().min(0).max(100).default(90),
  reportSummary: z.string().min(5, 'Le compte rendu d’enquête est obligatoire'),
  investigatorName: z.string().optional()
});

export const addRecoveryActionSchema = z.object({
  actionType: z.string().default('NOTE'),
  type: z.string().optional(),
  title: z.string().optional(),
  description: z.string().min(3, 'La description de l’action est obligatoire'),
  amountCollected: z.number().nonnegative().optional().default(0),
  performedBy: z.string().min(2, 'Le nom de l’intervenant est requis'),
  newStage: z.string().optional()
});

export type TransmitCaseInput = z.infer<typeof transmitCaseSchema>;
export type PayInvestigationFeeInput = z.infer<typeof payInvestigationFeeSchema>;
export type IssueAcknowledgmentInput = z.infer<typeof issueAcknowledgmentSchema>;
export type SubmitInvestigationReportInput = z.infer<typeof submitInvestigationReportSchema>;
export type AddRecoveryActionInput = z.infer<typeof addRecoveryActionSchema>;
