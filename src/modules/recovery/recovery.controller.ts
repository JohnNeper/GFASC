import { Request, Response, NextFunction } from 'express';
import { recoveryService } from './recovery.service.js';
import { sendSuccess, sendCreated } from '../../common/utils/response.js';
import { BadRequestError } from '../../common/errors/app-error.js';

export class RecoveryController {
  /**
   * Modèle de mandat de recouvrement
   */
  async getMandateTemplate(_req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const template = recoveryService.getMandateTemplate();
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="Mandat_Recouvrement_GFASC_Modele.txt"');
      res.send(template);
    } catch (err) {
      next(err);
    }
  }

  /**
   * Téléversement physique d'une pièce justificative de recouvrement (PDF ou Image)
   */
  async uploadAttachment(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.file?.buffer) {
        throw new BadRequestError('Fichier physique requis pour la pièce justificative de recouvrement.');
      }
      const docType = (req.body?.type as string) || 'OTHER';
      const result = await recoveryService.saveAttachmentFile(req.file, docType, req.user?.email);
      sendCreated(res, result, 'Pièce justificative de recouvrement sauvegardée sur le serveur.');
    } catch (err) {
      next(err);
    }
  }

  /**
   * PORTAIL BANQUE 1 : Transmission d'un dossier
   */
  async transmitCase(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const bankId = req.user?.bankId || req.body.bankId;
      const result = await recoveryService.transmitCase(req.body, bankId, req.user?.email);
      sendCreated(res, result, 'Dossier de recouvrement transmis avec succès à GFASC Inc.');
    } catch (err) {
      next(err);
    }
  }

  /**
   * PORTAIL BANQUE 2 : Paiement des frais de dépistage
   */
  async payInvestigationFee(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { caseId } = req.params;
      const result = await recoveryService.payInvestigationFee(caseId, req.body);
      sendSuccess(res, result, 'Frais de dépistage validés. L’équipe d’investigation GFASC est mobilisée.');
    } catch (err) {
      next(err);
    }
  }

  /**
   * PORTAIL GFASC 1 : Émission de l'Accusé de Réception formel
   */
  async issueAcknowledgment(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { caseId } = req.params;
      const userId = req.user?.userId;
      const result = await recoveryService.issueAcknowledgment(caseId, req.body, userId);
      sendCreated(res, result, 'Accusé de réception formel émis avec scellement numérique SHA-256.');
    } catch (err) {
      next(err);
    }
  }

  /**
   * PORTAIL GFASC 2 : Compte rendu du dépistage
   */
  async submitInvestigationReport(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { caseId } = req.params;
      const investigatorId = req.user?.userId;
      const result = await recoveryService.submitInvestigationReport(caseId, req.body, investigatorId);
      sendSuccess(res, result, 'Compte rendu de dépistage enregistré avec succès.');
    } catch (err) {
      next(err);
    }
  }

  /**
   * PORTAIL GFASC 3 : Ajout d'une action de recouvrement / encaissement
   */
  async addRecoveryAction(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { caseId } = req.params;
      const userId = req.user?.userId;
      const result = await recoveryService.addRecoveryAction(caseId, req.body, userId);
      sendCreated(res, result, 'Action de recouvrement enregistrée et rapport actualisé.');
    } catch (err) {
      next(err);
    }
  }

  /**
   * Consultation de tous les dossiers (Banque ou GFASC)
   */
  async listCases(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const bankId =
        req.user?.role === 'BANK_AGENT' ? req.user.bankId : (req.query.bankId as string | undefined);
      const cases = await recoveryService.listCases(bankId);
      sendSuccess(res, cases);
    } catch (err) {
      next(err);
    }
  }

  /**
   * Fiche détaillée d'un dossier
   */
  async getCaseById(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { caseId, id } = req.params;
      const targetId = caseId || id;
      const result = await recoveryService.getCaseById(
        targetId,
        req.user?.role === 'BANK_AGENT' ? req.user.bankId : undefined
      );
      sendSuccess(res, result);
    } catch (err) {
      next(err);
    }
  }

  /**
   * Rapport consolidé actualisé
   */
  async getSummaryReport(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { caseId, id } = req.params;
      const targetId = caseId || id;
      const result = await recoveryService.getCaseById(
        targetId,
        req.user?.role === 'BANK_AGENT' ? req.user.bankId : undefined
      );
      sendSuccess(res, result.report);
    } catch (err) {
      next(err);
    }
  }
}

export const recoveryController = new RecoveryController();
