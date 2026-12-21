// Webhook verification written without an algorithm allowlist.
import jwt from 'jsonwebtoken';

export function verifyWebhook(token: string, publicKeyPem: string) {
  return jwt.verify(token, publicKeyPem);
}
