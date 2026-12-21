// Shared-secret tokens only: nothing here is a public-key signature.
import jwt from 'jsonwebtoken';

const secret = process.env.JWT_SECRET!;

export const issue = (userId: string) => jwt.sign({ sub: userId }, secret, { algorithm: 'HS256', expiresIn: '1h' });
export const check = (token: string) => jwt.verify(token, secret, { algorithms: ['HS256'] });
