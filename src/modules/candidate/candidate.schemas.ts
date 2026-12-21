import { z } from 'zod';

export const applicantIdentitySchema = z.object({
  lastName: z.string().min(1, 'Le nom est obligatoire'),
  firstName: z.string().min(1, 'Le prénom est obligatoire'),
  dateOfBirth: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Format date requis: AAAA-MM-JJ'),
  passportNumber: z.string().min(5, 'Numéro de passeport invalide'),
  photo: z.string().optional()
});

export const sponsorIdentitySchema = z.object({
  lastName: z.string().min(1, 'Le nom du garant est obligatoire'),
  firstName: z.string().min(1, 'Le prénom du garant est obligatoire'),
  relation: z.string().min(1, 'Le lien de parenté est obligatoire'),
  email: z.string().email('Courriel du garant invalide'),
  address: z.string().min(1, 'L\'adresse de résidence du garant est obligatoire'),
  photo: z.string().optional()
});

export const submitApplicationSchema = z.object({
  holder: z.enum(['SELF', 'SPONSOR'], {
    errorMap: () => ({ message: 'Le titulaire des fonds doit être SELF ou SPONSOR' })
  }),
  applicationType: z.string().min(1, 'La nature de la demande est obligatoire'),
  school: z.string().min(1, 'L\'établissement d\'enseignement est obligatoire'),
  applicant: applicantIdentitySchema,
  sponsor: sponsorIdentitySchema.optional(),
  bankId: z.string().optional(),
  bankName: z.string().min(1, 'Le nom de la banque est obligatoire'),
  accountNumber: z.string().min(5, 'Le numéro de compte doit comporter au moins 5 caractères'),
  fundSource: z.string().min(1, 'L\'origine des fonds est obligatoire')
}).refine(data => {
  if (data.holder === 'SPONSOR') {
    return !!data.sponsor && !!data.sponsor.lastName && !!data.sponsor.email;
  }
  return true;
}, {
  message: 'Les informations du garant (sponsor) sont obligatoires lorsque le titulaire est SPONSOR',
  path: ['sponsor']
});

export const updateProfileSchema = z.object({
  firstName: z.string().optional(),
  lastName: z.string().optional(),
  phone: z.string().optional(),
  avatarUrl: z.string().optional(),
  residence: z.string().optional(),
  residenceCountry: z.string().optional(),
  nationality: z.string().optional(),
  dateOfBirth: z.string().optional()
});

export type SubmitApplicationInput = z.infer<typeof submitApplicationSchema>;
export type UpdateProfileInput = z.infer<typeof updateProfileSchema>;
