import fs from 'fs';
import path from 'path';
import { prisma } from '../../lib/prisma.js';
import { config } from '../../config/env.js';
import { BankStatus } from '@prisma/client';
import { BadRequestError, ForbiddenError, NotFoundError } from '../../common/errors/app-error.js';

export type VaultSource = 'candidate' | 'bank' | 'recovery';
export type VaultTableName =
  | 'applications'
  | 'candidates'
  | 'documents'
  | 'banks'
  | 'authorities'
  | 'recovery'
  | 'users'
  | 'audits'
  | 'emails'
  | 'notifications';

const VALID_TABLES: VaultTableName[] = [
  'applications',
  'candidates',
  'documents',
  'banks',
  'authorities',
  'recovery',
  'users',
  'audits',
  'emails',
  'notifications'
];

function getUploadRoot(): string {
  return path.resolve(config.uploadDir);
}

export function resolveSafeUploadPath(storageKey?: string | null): {
  fullPath: string | null;
  exists: boolean;
} {
  if (!storageKey) return { fullPath: null, exists: false };
  const cleanKey = storageKey.replace(/^\/+/, '').replace(/^uploads\//, '');
  const uploadRoot = getUploadRoot();
  const resolved = path.resolve(uploadRoot, cleanKey);
  if (!resolved.startsWith(uploadRoot + path.sep)) {
    return { fullPath: null, exists: false };
  }
  return { fullPath: resolved, exists: fs.existsSync(resolved) };
}

export function sanitizeNoPasswords<T>(value: T): T {
  if (value === null || value === undefined || typeof value !== 'object') return value;
  if (value instanceof Date) return value;
  if (Array.isArray(value)) {
    return value.map(item => sanitizeNoPasswords(item)) as unknown as T;
  }
  const obj = value as Record<string, unknown>;
  // Préserver les objets Decimal/Buffer qui exposent toFixed ou isBuffer
  if (typeof (obj as any).toFixed === 'function' && typeof (obj as any).toNumber === 'function') {
    return Number((obj as any).toString()) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k === 'password') continue;
    out[k] = sanitizeNoPasswords(v);
  }
  return out as T;
}

export async function getDatabaseOverview() {
  const [
    users,
    candidates,
    applications,
    candidateDocuments,
    banks,
    pendingBanks,
    activeBanks,
    authorities,
    recoveryCases,
    recoveryAttachments,
    auditLogs,
    emailLogs,
    notifications,
    candSizeSum,
    bankSizeSum,
    recSizeSum
  ] = await Promise.all([
    prisma.user.count(),
    prisma.candidateProfile.count(),
    prisma.candidateApplication.count(),
    prisma.candidateDocument.count(),
    prisma.bankInstitution.count(),
    prisma.bankInstitution.count({ where: { status: BankStatus.PENDING } }),
    prisma.bankInstitution.count({ where: { status: BankStatus.ACTIVE } }),
    prisma.authorityProfile.count(),
    prisma.recoveryCase.count(),
    prisma.recoveryAttachment.count(),
    prisma.auditLog.count(),
    prisma.emailLog.count(),
    prisma.notification.count(),
    prisma.candidateDocument.aggregate({ _sum: { fileSize: true } }),
    prisma.bankInstitution.aggregate({ _sum: { licenseFileSize: true } }),
    prisma.recoveryAttachment.aggregate({ _sum: { fileSize: true } })
  ]);

  const totalStorageBytes =
    Number(candSizeSum._sum.fileSize || 0) +
    Number(bankSizeSum._sum.licenseFileSize || 0) +
    Number(recSizeSum._sum.fileSize || 0);

  return {
    users,
    candidates,
    applications,
    candidateDocuments,
    banks,
    pendingBanks,
    activeBanks,
    authorities,
    recoveryCases,
    recoveryAttachments,
    totalDocuments: candidateDocuments + recoveryAttachments,
    auditLogs,
    emailLogs,
    notifications,
    totalStorageBytes
  };
}

export async function listVaultDocuments(params: { source?: string; search?: string }) {
  const sourceFilter = (params.source || 'ALL').toLowerCase();
  const search = (params.search || '').trim().toLowerCase();

  const [candDocs, bankDocs, recDocs] = await Promise.all([
    sourceFilter === 'all' || sourceFilter === 'candidate'
      ? prisma.candidateDocument.findMany({
        orderBy: { uploadedAt: 'desc' },
        include: {
          candidate: {
            select: {
              reference: true,
              firstName: true,
              lastName: true,
              user: { select: { email: true } }
            }
          },
          application: { select: { reference: true, status: true } }
        }
      })
      : Promise.resolve([]),
    sourceFilter === 'all' || sourceFilter === 'bank'
      ? prisma.bankInstitution.findMany({
        where: {
          OR: [{ licenseStorageKey: { not: null } }, { licenseFileUrl: { not: null } }]
        },
        orderBy: { createdAt: 'desc' }
      })
      : Promise.resolve([]),
    sourceFilter === 'all' || sourceFilter === 'recovery'
      ? prisma.recoveryAttachment.findMany({
        orderBy: { uploadedAt: 'desc' },
        include: {
          case: {
            select: {
              reference: true,
              debtorName: true,
              status: true,
              bank: { select: { name: true, representativeEmail: true } }
            }
          }
        }
      })
      : Promise.resolve([])
  ]);

  const normalized = [
    ...candDocs.map(d => {
      const disk = resolveSafeUploadPath(d.storageKey || d.fileUrl);
      return {
        source: 'candidate' as VaultSource,
        id: d.id,
        name: d.fileName,
        category: d.type,
        mimeType: d.mimeType,
        size: d.fileSize,
        checksumSha256: d.checksumSha256,
        ownerName: `${d.candidate.firstName} ${d.candidate.lastName}`.trim(),
        ownerEmail: d.candidate.user.email,
        reference: d.application?.reference || d.candidate.reference,
        status: d.application?.status || (d.isVerified ? 'VERIFIED' : 'PENDING'),
        uploadedAt: d.uploadedAt.toISOString(),
        fileUrl: d.fileUrl,
        existsOnDisk: disk.exists,
        vaultFilePath: `/admin/database/files/candidate/${d.id}`
      };
    }),
    ...bankDocs.map(b => {
      const disk = resolveSafeUploadPath(b.licenseStorageKey || b.licenseFileUrl);
      return {
        source: 'bank' as VaultSource,
        id: b.id,
        name: b.licenseFileName || `Agrement_${b.code}.pdf`,
        category: 'KYB_BANK_LICENSE',
        mimeType: b.licenseMimeType || 'application/pdf',
        size: b.licenseFileSize || 0,
        checksumSha256: b.licenseChecksum || '',
        ownerName: b.name,
        ownerEmail: b.representativeEmail || '—',
        reference: b.kybReference || b.code,
        status: b.status,
        uploadedAt: b.createdAt.toISOString(),
        fileUrl: b.licenseFileUrl || '',
        existsOnDisk: disk.exists,
        vaultFilePath: `/admin/database/files/bank/${b.id}`
      };
    }),
    ...recDocs.map(r => {
      const disk = resolveSafeUploadPath(r.storageKey || r.fileUrl);
      return {
        source: 'recovery' as VaultSource,
        id: r.id,
        name: r.fileName,
        category: `RECOVERY_${r.type}`,
        mimeType: r.mimeType,
        size: r.fileSize,
        checksumSha256: r.checksumSha256,
        ownerName: `${r.case.bank?.name || 'Banque'} (${r.case.debtorName})`,
        ownerEmail: r.case.bank?.representativeEmail || '—',
        reference: r.case.reference,
        status: r.case.status,
        uploadedAt: r.uploadedAt.toISOString(),
        fileUrl: r.fileUrl || '',
        existsOnDisk: disk.exists,
        vaultFilePath: `/admin/database/files/recovery/${r.id}`
      };
    })
  ];

  const filtered = search
    ? normalized.filter(item =>
      [
        item.name,
        item.category,
        item.ownerName,
        item.ownerEmail,
        item.reference,
        item.checksumSha256,
        item.source
      ]
        .join(' ')
        .toLowerCase()
        .includes(search)
    )
    : normalized;

  filtered.sort((a, b) => new Date(b.uploadedAt).getTime() - new Date(a.uploadedAt).getTime());
  return filtered;
}

export async function resolveVaultFile(source: string, id: string) {
  if (source !== 'candidate' && source !== 'bank' && source !== 'recovery') {
    throw new BadRequestError('Source documentaire invalide (valeurs : candidate, bank, recovery).');
  }

  let storageKey: string | null = null;
  let fileName = 'document';
  let mimeType = 'application/octet-stream';

  if (source === 'candidate') {
    const doc = await prisma.candidateDocument.findUnique({ where: { id } });
    if (!doc) throw new NotFoundError('Document candidat introuvable.');
    storageKey = doc.storageKey || doc.fileUrl;
    fileName = doc.fileName;
    mimeType = doc.mimeType || mimeType;
  } else if (source === 'bank') {
    const bank = await prisma.bankInstitution.findUnique({ where: { id } });
    if (!bank) throw new NotFoundError('Document KYB bancaire introuvable.');
    storageKey = bank.licenseStorageKey || bank.licenseFileUrl;
    fileName = bank.licenseFileName || `Agrement_${bank.code}.pdf`;
    mimeType = bank.licenseMimeType || 'application/pdf';
  } else {
    const att = await prisma.recoveryAttachment.findUnique({ where: { id } });
    if (!att) throw new NotFoundError('Pièce de recouvrement introuvable.');
    storageKey = att.storageKey || att.fileUrl;
    fileName = att.fileName;
    mimeType = att.mimeType || mimeType;
  }

  if (!storageKey) {
    throw new NotFoundError('Aucun chemin de stockage physique enregistré pour ce document.');
  }

  const cleanKey = storageKey.replace(/^\/+/, '').replace(/^uploads\//, '');
  const uploadRoot = getUploadRoot();
  const fullPath = path.resolve(uploadRoot, cleanKey);
  if (!fullPath.startsWith(uploadRoot + path.sep)) {
    throw new ForbiddenError('Accès au chemin fichier refusé par sécurité.');
  }
  if (!fs.existsSync(fullPath)) {
    throw new NotFoundError('Le fichier physique est introuvable sur le serveur.');
  }

  return { fullPath, fileName, mimeType };
}

export async function queryVaultTable(params: {
  table: string;
  search?: string;
  page?: number;
  limit?: number;
}) {
  const table = params.table as VaultTableName;
  if (!VALID_TABLES.includes(table)) {
    throw new BadRequestError(
      `Table inconnue. Tables autorisées : ${VALID_TABLES.join(', ')}`
    );
  }

  const page = Math.max(1, Number(params.page || 1));
  const limit = Math.min(250, Math.max(1, Number(params.limit || 50)));
  const skip = (page - 1) * limit;
  const search = (params.search || '').trim();

  if (table === 'applications') {
    const where = search
      ? {
        OR: [
          { reference: { contains: search, mode: 'insensitive' as const } },
          { applicantFirstName: { contains: search, mode: 'insensitive' as const } },
          { applicantLastName: { contains: search, mode: 'insensitive' as const } },
          { applicantPassportNumber: { contains: search, mode: 'insensitive' as const } },
          { bankName: { contains: search, mode: 'insensitive' as const } },
          { certificateRef: { contains: search, mode: 'insensitive' as const } }
        ]
      }
      : {};
    const [rows, total] = await Promise.all([
      prisma.candidateApplication.findMany({
        where,
        skip,
        take: limit,
        orderBy: { submittedAt: 'desc' },
        include: {
          bank: { select: { id: true, name: true, code: true, swiftCode: true, status: true, country: true } },
          candidate: {
            select: {
              id: true,
              reference: true,
              phone: true,
              nationality: true,
              user: { select: { id: true, email: true } }
            }
          },
          _count: { select: { documents: true } }
        }
      }),
      prisma.candidateApplication.count({ where })
    ]);
    return { table, rows: sanitizeNoPasswords(rows), total, page, limit };
  }

  if (table === 'candidates') {
    const where = search
      ? {
        OR: [
          { reference: { contains: search, mode: 'insensitive' as const } },
          { firstName: { contains: search, mode: 'insensitive' as const } },
          { lastName: { contains: search, mode: 'insensitive' as const } },
          { passportNumber: { contains: search, mode: 'insensitive' as const } },
          { user: { email: { contains: search, mode: 'insensitive' as const } } }
        ]
      }
      : {};
    const [rows, total] = await Promise.all([
      prisma.candidateProfile.findMany({
        where,
        skip,
        take: limit,
        orderBy: { createdAt: 'desc' },
        include: {
          user: { select: { id: true, email: true, fullName: true, role: true, createdAt: true } },
          applications: { select: { id: true, reference: true, status: true, bankName: true } },
          _count: { select: { documents: true, applications: true } }
        }
      }),
      prisma.candidateProfile.count({ where })
    ]);
    return { table, rows: sanitizeNoPasswords(rows), total, page, limit };
  }

  if (table === 'authorities') {
    const where = search
      ? {
        OR: [
          { institutionName: { contains: search, mode: 'insensitive' as const } },
          { badgeNumber: { contains: search, mode: 'insensitive' as const } },
          { accreditationRef: { contains: search, mode: 'insensitive' as const } },
          { country: { contains: search, mode: 'insensitive' as const } },
          { user: { email: { contains: search, mode: 'insensitive' as const } } }
        ]
      }
      : {};
    const [rows, total] = await Promise.all([
      prisma.authorityProfile.findMany({
        where,
        skip,
        take: limit,
        orderBy: { createdAt: 'desc' },
        include: {
          user: { select: { id: true, email: true, fullName: true, role: true, createdAt: true } }
        }
      }),
      prisma.authorityProfile.count({ where })
    ]);
    const safeRows = rows.map(r => {
      const { accessKeyHash: _hidden, ...rest } = r;
      return rest;
    });
    return { table, rows: sanitizeNoPasswords(safeRows), total, page, limit };
  }

  if (table === 'documents') {
    const allDocs = await listVaultDocuments({ source: 'ALL', search });
    return {
      table,
      rows: allDocs.slice(skip, skip + limit),
      total: allDocs.length,
      page,
      limit
    };
  }

  if (table === 'banks') {
    const where = search
      ? {
        OR: [
          { name: { contains: search, mode: 'insensitive' as const } },
          { code: { contains: search, mode: 'insensitive' as const } },
          { swiftCode: { contains: search, mode: 'insensitive' as const } },
          { kybReference: { contains: search, mode: 'insensitive' as const } },
          { representativeEmail: { contains: search, mode: 'insensitive' as const } }
        ]
      }
      : {};
    const [rows, total] = await Promise.all([
      prisma.bankInstitution.findMany({
        where,
        skip,
        take: limit,
        orderBy: { createdAt: 'desc' },
        include: {
          users: { select: { id: true, email: true, fullName: true, role: true, createdAt: true } },
          _count: { select: { applications: true, cases: true } }
        }
      }),
      prisma.bankInstitution.count({ where })
    ]);
    return { table, rows: sanitizeNoPasswords(rows), total, page, limit };
  }

  if (table === 'recovery') {
    const where = search
      ? {
        OR: [
          { reference: { contains: search, mode: 'insensitive' as const } },
          { debtorName: { contains: search, mode: 'insensitive' as const } },
          { debtorAccountNumber: { contains: search, mode: 'insensitive' as const } }
        ]
      }
      : {};
    const [rows, total] = await Promise.all([
      prisma.recoveryCase.findMany({
        where,
        skip,
        take: limit,
        orderBy: { createdAt: 'desc' },
        include: {
          bank: { select: { id: true, name: true, code: true, country: true } },
          investigation: true,
          acknowledgment: true,
          _count: { select: { attachments: true, actions: true } }
        }
      }),
      prisma.recoveryCase.count({ where })
    ]);
    return { table, rows: sanitizeNoPasswords(rows), total, page, limit };
  }

  if (table === 'users') {
    const where = search
      ? {
        OR: [
          { email: { contains: search, mode: 'insensitive' as const } },
          { fullName: { contains: search, mode: 'insensitive' as const } }
        ]
      }
      : {};
    const [rows, total] = await Promise.all([
      prisma.user.findMany({
        where,
        skip,
        take: limit,
        orderBy: { createdAt: 'desc' },
        select: {
          id: true,
          email: true,
          fullName: true,
          role: true,
          bankId: true,
          bank: { select: { id: true, name: true, status: true, country: true } },
          authorityName: true,
          authorityCountry: true,
          authorityBadge: true,
          candidateProfile: { select: { id: true, reference: true, isEmailVerified: true } },
          createdAt: true,
          updatedAt: true
        }
      }),
      prisma.user.count({ where })
    ]);
    return { table, rows: sanitizeNoPasswords(rows), total, page, limit };
  }

  if (table === 'audits') {
    const where = search
      ? {
        OR: [
          { actorEmail: { contains: search, mode: 'insensitive' as const } },
          { action: { contains: search, mode: 'insensitive' as const } },
          { entity: { contains: search, mode: 'insensitive' as const } },
          { entityId: { contains: search, mode: 'insensitive' as const } }
        ]
      }
      : {};
    const [rows, total] = await Promise.all([
      prisma.auditLog.findMany({ where, skip, take: limit, orderBy: { timestamp: 'desc' } }),
      prisma.auditLog.count({ where })
    ]);
    return { table, rows, total, page, limit };
  }

  if (table === 'emails') {
    const where = search
      ? {
        OR: [
          { to: { contains: search, mode: 'insensitive' as const } },
          { subject: { contains: search, mode: 'insensitive' as const } },
          { template: { contains: search, mode: 'insensitive' as const } },
          { status: { contains: search, mode: 'insensitive' as const } }
        ]
      }
      : {};
    const [rows, total] = await Promise.all([
      prisma.emailLog.findMany({ where, skip, take: limit, orderBy: { createdAt: 'desc' } }),
      prisma.emailLog.count({ where })
    ]);
    return { table, rows, total, page, limit };
  }

  // notifications
  const where = search
    ? {
      OR: [
        { title: { contains: search, mode: 'insensitive' as const } },
        { body: { contains: search, mode: 'insensitive' as const } },
        { category: { contains: search, mode: 'insensitive' as const } }
      ]
    }
    : {};
  const [rows, total] = await Promise.all([
    prisma.notification.findMany({
      where,
      skip,
      take: limit,
      orderBy: { createdAt: 'desc' },
      include: { user: { select: { id: true, email: true, fullName: true, role: true } } }
    }),
    prisma.notification.count({ where })
  ]);
  return { table, rows: sanitizeNoPasswords(rows), total, page, limit };
}

