/**
 * Transforme une CandidateApplication Prisma (+ candidate, bank, documents) en objet VerificationCase unifié
 */
export function mapDbApplicationToCase(app: any) {
  const candidateEmail = app.candidate?.user?.email || '';
  const passportNum = app.applicantPassportNumber || app.candidate?.passportNumber || '';
  const passportSuffix = passportNum ? passportNum.slice(-4).toUpperCase() : '';

  // Fusionner les documents liés à la demande ET les documents du profil candidat sans doublon
  const rawDocs = [...(app.documents || []), ...(app.candidate?.documents || [])];
  const seenIds = new Set<string>();
  const mergedDocs = rawDocs.filter((d: any) => {
    if (!d?.id || seenIds.has(d.id)) return false;
    seenIds.add(d.id);
    return true;
  });

  return {
    id: app.id,
    reference: app.reference,
    candidate: {
      id: app.candidate?.id || app.candidateId,
      reference: app.candidate?.reference || '',
      firstName: app.applicantFirstName || app.candidate?.firstName || '',
      lastName: app.applicantLastName || app.candidate?.lastName || '',
      email: candidateEmail,
      dateOfBirth: (app.applicantDateOfBirth || app.candidate?.dateOfBirth || new Date()).toISOString().split('T')[0],
      nationality: app.candidate?.nationality || 'CM',
      residence: app.candidate?.residenceCountry || 'CM',
      phone: app.candidate?.phone || '',
      passportNumber: passportNum,
      passportSuffix
    },
    status: app.status,
    bankId: app.bankId || '',
    bankName: app.bank?.name || app.bankName || '',
    submittedAt: app.submittedAt.toISOString(),
    risk: (app.risk || 'LOW') as 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL',
    cadBalance: app.cadBalance ? Number(app.cadBalance) : 0,
    localBalance: app.localBalance ? Number(app.localBalance) : 0,
    currency: app.currency || 'XAF',
    rate: app.exchangeRate ? Number(app.exchangeRate) : 0,
    bclLetter: app.bclData || undefined,
    rejectionReason: app.rejectionReason || undefined,
    rejectionComment: app.rejectionComment || undefined,
    mandate: {
      signed: app.mandateSigned,
      signedAt: app.mandateSignedAt ? app.mandateSignedAt.toISOString() : undefined,
      signature: app.mandateSignature || undefined,
      hash: app.mandateHash || undefined
    },
    payment: {
      status: app.paymentStatus === 'PAID' ? 'SUCCESS' : 'IDLE',
      method: app.paymentMethod || undefined,
      amount: app.paymentAmount ? Number(app.paymentAmount) : 350,
      currency: app.paymentCurrency || 'CAD',
      receipt: app.paymentReceipt || undefined,
      paidAt: app.paymentPaidAt ? app.paymentPaidAt.toISOString() : undefined
    },
    certificateRef: app.certificateRef || undefined,
    certificateHash: app.certificateHash || undefined,
    certificateIssuedAt: app.certificateIssuedAt ? app.certificateIssuedAt.toISOString().split('T')[0] : undefined,
    certificateExpiresAt: app.certificateExpiresAt ? app.certificateExpiresAt.toISOString().split('T')[0] : undefined,
    certificateStatus: app.certificateStatus || undefined,
    documents: mergedDocs.map((d: any) => {
      const bankReview = d.ocrData?.bankReview || undefined;
      const computedStatus =
        bankReview?.status === 'FLAGGED'
          ? 'REJECTED'
          : d.isVerified
            ? 'VALIDATED'
            : 'PENDING';
      return {
        id: d.id,
        name: d.fileName,
        size: d.fileSize,
        type: d.mimeType,
        category: d.type,
        fileUrl: d.fileUrl,
        status: computedStatus,
        date: d.uploadedAt.toISOString().split('T')[0],
        checksumSha256: d.checksumSha256,
        ocr: d.ocrData || undefined,
        bankReview
      };
    }),
    application: {
      caseNumber: app.reference,
      holder: app.holder,
      applicant: {
        lastName: app.applicantLastName,
        firstName: app.applicantFirstName,
        dateOfBirth: app.applicantDateOfBirth.toISOString().split('T')[0],
        passportNumber: app.applicantPassportNumber,
        photo: app.applicantPhotoUrl || undefined
      },
      applicationType: app.applicationType,
      school: app.school,
      sponsor: app.sponsorLastName
        ? {
            lastName: app.sponsorLastName,
            firstName: app.sponsorFirstName || '',
            relation: app.sponsorRelation || '',
            email: app.sponsorEmail || '',
            address: app.sponsorAddress || '',
            photo: app.sponsorPhotoUrl || undefined
          }
        : undefined,
      bankId: app.bankId || '',
      bankName: app.bank?.name || app.bankName,
      accountNumber: app.accountNumber,
      fundSource: app.fundSource,
      submittedAt: app.submittedAt.toISOString()
    }
  };
}

