import { z } from 'zod';

export const registerCandidateSchema = z.object({
  email: z.string().email('Format de courriel invalide'),
  password: z.string().min(6, 'Le mot de passe doit contenir au moins 6 caractères'),
  firstName: z.string().min(2, 'Le prénom doit contenir au moins 2 caractères'),
  lastName: z.string().min(2, 'Le nom doit contenir au moins 2 caractères'),
  dateOfBirth: z.string().min(4, 'La date de naissance est requise'),
  nationality: z.string().min(2).default('CM'),
  residence: z.string().min(2).default('CM'),
  phone: z.string().optional(),
  passportNumber: z.string().optional()
});

export const loginSchema = z.object({
  email: z.string().email('Format de courriel invalide'),
  password: z.string().min(1, 'Le mot de passe est obligatoire'),
  role: z.string().optional(),
  requireMfa: z.boolean().optional()
});

export const adminLoginSchema = z.object({
  email: z.string().email('Format de courriel administrateur invalide'),
  password: z.string().min(1, 'Le mot de passe administrateur est obligatoire'),
  accessKey: z.string().min(8, 'La clé d’accès sécurisée (Vault Key) est obligatoire'),
  requireMfa: z.boolean().optional()
});

export const verifyEmailSchema = z.object({
  email: z.string().email('Format de courriel invalide'),
  code: z.string().min(6, 'Le code de vérification à 6 chiffres est requis').max(6)
});

export const resendCodeSchema = z.object({
  email: z.string().email('Format de courriel invalide')
});

function parseJsonStringArray(val: unknown): string[] | undefined {
  if (Array.isArray(val)) return val.map(v => String(v).trim()).filter(Boolean);
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!trimmed) return undefined;
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) return parsed.map(v => String(v).trim()).filter(Boolean);
    } catch {
      return trimmed.split(',').map(s => s.trim()).filter(Boolean);
    }
  }
  return undefined;
}

export const registerBankSchema = z.object({
  name: z.string().min(2, 'La dénomination officielle de la banque est requise'),
  initials: z.string().optional(),
  bankCategory: z.string().optional().default('COMMERCIAL_BANK'),
  country: z.string().min(2, 'Le code pays est requis').default('CM'),
  hqAddress: z.string().optional(),
  website: z.string().optional(),
  swiftCode: z.string().min(4, 'Le code SWIFT / BIC officiel est requis'),
  licenseNumber: z.string().min(2, 'Le numéro d’agrément bancaire est requis'),
  regulatorAuthority: z.string().optional(),
  currencies: z.preprocess(parseJsonStringArray, z.array(z.string()).optional()),
  accountTypes: z.preprocess(parseJsonStringArray, z.array(z.string()).optional()),
  email: z.string().email('Format de courriel bancaire invalide'),
  password: z.string().min(8, 'Le mot de passe doit contenir au moins 8 caractères'),
  contactName: z.string().min(2, 'Le nom complet de l’officier de conformité est requis'),
  representativeTitle: z.string().optional(),
  representativePhone: z.string().optional(),
  agentMatricule: z.string().optional()
});

export const registerAuthoritySchema = z.object({
  authorityName: z.string().min(2, 'Le nom de l’autorité ou du consulat est requis'),
  authorityWindow: z.enum(['IRCC', 'SPECIFIC']).optional().default('SPECIFIC'),
  irccRole: z.enum(['MANAGER', 'AGENT']).optional(),
  specificCategory: z.string().optional(),
  requestedLevel: z.enum(['RVD_ONLY', 'DEEP']).optional(),
  authorityType: z
    .enum(['CONSULATE', 'EMBASSY', 'IMMIGRATION_AGENCY', 'MINISTRY', 'BORDER_SECURITY', 'REGULATOR'])
    .optional()
    .default('CONSULATE'),
  country: z.string().min(2).default('CA'),
  department: z.string().optional(),
  badgeNumber: z.string().min(2, 'Le matricule ou code d’accréditation diplomatique est requis'),
  diplomaticNoteRef: z.string().optional(),
  officerName: z.string().min(2, 'Le nom de l’officier consulaire ou gouvernemental est requis'),
  email: z.string().email('Format de courriel gouvernemental invalide'),
  password: z.string().min(8, 'Le mot de passe doit contenir au moins 8 caractères')
});

export const authorityLoginSchema = z.object({
  email: z.string().email('Format de courriel gouvernemental invalide'),
  password: z.string().min(1, 'Le mot de passe est obligatoire'),
  badgeNumber: z.string().min(2, 'Le matricule diplomatique / badge officiel est obligatoire'),
  accessKey: z.string().min(8, 'La clé d’habilitation souveraine (GFASC-GOV-...) est obligatoire'),
  authorityWindow: z.enum(['IRCC', 'SPECIFIC']).optional(),
  requireMfa: z.boolean().optional()
});

export const verifyOtpChallengeSchema = z.object({
  challengeId: z.string().min(6, 'Identifiant de vérification invalide'),
  code: z.string().regex(/^\d{6}$/, 'Le code de confirmation doit contenir exactement 6 chiffres')
});

export const resendOtpChallengeSchema = z.object({
  challengeId: z.string().min(6, 'Identifiant de vérification invalide')
});

export type RegisterCandidateInput = z.infer<typeof registerCandidateSchema>;
export type LoginInput = z.infer<typeof loginSchema>;
export type AdminLoginInput = z.infer<typeof adminLoginSchema>;
export type AuthorityLoginInput = z.infer<typeof authorityLoginSchema>;
export type VerifyEmailInput = z.infer<typeof verifyEmailSchema>;
export type ResendCodeInput = z.infer<typeof resendCodeSchema>;
export type RegisterBankInput = z.infer<typeof registerBankSchema>;
export type RegisterAuthorityInput = z.infer<typeof registerAuthoritySchema>;
export type VerifyOtpChallengeInput = z.infer<typeof verifyOtpChallengeSchema>;
export type ResendOtpChallengeInput = z.infer<typeof resendOtpChallengeSchema>;
