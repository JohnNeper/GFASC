import { Router, Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import { prisma } from '../../lib/prisma.js';
import { requireAdminVault } from '../../common/middlewares/auth.middleware.js';
import { sendSuccess, sendCreated } from '../../common/utils/response.js';
import { BadRequestError, NotFoundError } from '../../common/errors/app-error.js';
import { BankStatus } from '@prisma/client';

export const institutionRouter = Router();

// GET /api/v1/institutions — Uniquement les banques validées (ACTIVE) par GFASC Admin
institutionRouter.get('/', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    const banks = await prisma.bankInstitution.findMany({
      where: { status: BankStatus.ACTIVE },
      orderBy: { name: 'asc' }
    });

    const formatted = banks.map(b => ({
      id: b.id,
      code: b.code,
      name: b.name,
      initials: b.initials || b.code.split('-')[0] || b.name.slice(0, 2).toUpperCase(),
      country: b.country,
      swiftCode: b.swiftCode || undefined,
      licenseNumber: b.licenseNumber || undefined,
      currencies: b.currencies?.length ? b.currencies : ['CAD', 'USD', 'EUR', 'XAF'],
      accountTypes: b.accountTypes?.length ? b.accountTypes : ['Compte Courant', 'Compte Épargne'],
      status: b.status,
      partnerType: 'BANK' as const
    }));

    sendSuccess(res, formatted);
  } catch (err) {
    next(err);
  }
});

// POST /api/v1/institutions/select — Vérifier qu'une banque sélectionnée est bien accréditée (ACTIVE)
institutionRouter.post('/select', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { id } = req.body;
    const bank = await prisma.bankInstitution.findFirst({
      where: { id, status: BankStatus.ACTIVE }
    });
    if (!bank) {
      throw new NotFoundError('Banque partenaire introuvable ou non encore validée par GFASC Inc.');
    }

    sendSuccess(res, { selectedBank: bank.id, bankName: bank.name }, 'Banque sélectionnée avec succès.');
  } catch (err) {
    next(err);
  }
});

// PARTNERS ROUTES (strictement réservées à l'Administration GFASC via session ADMIN_VAULT)
export const partnerRouter = Router();
partnerRouter.use(requireAdminVault);

partnerRouter.post('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const {
      id,
      name,
      initials,
      country,
      swiftCode,
      swift,
      code,
      licenseNumber,
      regulatorAuthority,
      hqAddress,
      website,
      currencies,
      accountTypes,
      contact,
      status
    } = req.body;

    if (!name || String(name).trim().length < 2) {
      throw new BadRequestError('Le nom de la banque est requis.');
    }

    const bankCountry = (country || 'CM').trim().toUpperCase();
    const generatedCode =
      code ||
      `${String(name).replace(/[^a-zA-Z0-9]/g, '').slice(0, 5).toUpperCase()}-${bankCountry}-${crypto.randomInt(100, 999)}`;

    const targetStatus: BankStatus =
      status === 'ACTIVE' || status === 'PENDING' || status === 'SUSPENDED' || status === 'REJECTED'
        ? (status as BankStatus)
        : BankStatus.ACTIVE;

    let partner;
    if (id) {
      const existing = await prisma.bankInstitution.findUnique({ where: { id } });
      if (existing) {
        partner = await prisma.bankInstitution.update({
          where: { id },
          data: {
            name: String(name).trim(),
            initials: initials ? String(initials).trim().toUpperCase() : existing.initials,
            country: bankCountry,
            swiftCode: (swiftCode || swift || existing.swiftCode || '').toUpperCase() || null,
            licenseNumber: licenseNumber ?? existing.licenseNumber,
            regulatorAuthority: regulatorAuthority ?? existing.regulatorAuthority,
            hqAddress: hqAddress ?? existing.hqAddress,
            website: website ?? existing.website,
            currencies: Array.isArray(currencies) ? currencies : existing.currencies,
            accountTypes: Array.isArray(accountTypes) ? accountTypes : existing.accountTypes,
            representativeEmail: contact ?? existing.representativeEmail,
            status: targetStatus
          }
        });
      }
    }

    if (!partner) {
      partner = await prisma.bankInstitution.create({
        data: {
          code: generatedCode,
          name: String(name).trim(),
          initials: (initials || String(name).slice(0, 3)).trim().toUpperCase(),
          country: bankCountry,
          swiftCode: (swiftCode || swift || '').toUpperCase() || null,
          licenseNumber: licenseNumber || null,
          regulatorAuthority: regulatorAuthority || null,
          hqAddress: hqAddress || null,
          website: website || null,
          currencies: Array.isArray(currencies) ? currencies : ['CAD', 'USD', 'EUR', 'XAF'],
          accountTypes: Array.isArray(accountTypes) ? accountTypes : ['Compte Courant', 'Compte Épargne'],
          representativeEmail: contact || null,
          status: targetStatus,
          kybReference: `KYB-ADM-${new Date().getFullYear()}-${crypto.randomInt(1000, 9999)}`
        }
      });
    }

    sendCreated(res, partner, 'Banque partenaire enregistrée.');
  } catch (err) {
    next(err);
  }
});

partnerRouter.patch('/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { id } = req.params;
    const bank = await prisma.bankInstitution.findUnique({ where: { id } });
    if (!bank) throw new NotFoundError('Banque partenaire introuvable.');

    const nextStatus =
      req.body.status === 'ACTIVE' ||
      req.body.status === 'PENDING' ||
      req.body.status === 'SUSPENDED' ||
      req.body.status === 'REJECTED'
        ? (req.body.status as BankStatus)
        : bank.status;

    const updated = await prisma.bankInstitution.update({
      where: { id },
      data: {
        status: nextStatus,
        reviewedByEmail: req.user?.email || null,
        reviewedAt: new Date()
      }
    });

    sendSuccess(res, updated);
  } catch (err) {
    next(err);
  }
});

partnerRouter.delete('/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { id } = req.params;
    const bank = await prisma.bankInstitution.findUnique({ where: { id } });
    if (!bank) throw new NotFoundError('Banque partenaire introuvable.');

    await prisma.bankInstitution.delete({ where: { id } });
    sendSuccess(res, { deleted: true }, 'Banque partenaire supprimée.');
  } catch (err) {
    next(err);
  }
});
