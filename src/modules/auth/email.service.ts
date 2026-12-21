import { mailService } from '../mail/mail.service.js';

interface SendVerificationEmailOptions {
  email: string;
  code: string;
  firstName?: string;
}

class EmailService {
  async sendVerificationCode(opts: SendVerificationEmailOptions) {
    return mailService.sendVerificationCode(opts);
  }
}

export const emailService = new EmailService();
