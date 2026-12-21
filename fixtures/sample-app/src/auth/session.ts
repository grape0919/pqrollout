// After login the ID token is kept in a cookie and read back on each request.
import type { Request, Response } from 'express';

export function startSession(res: Response, idToken: string) {
  res.cookie('session', idToken, { httpOnly: true, secure: true, sameSite: 'lax' });
}

export function readSession(req: Request): string | undefined {
  return req.cookies?.session;
}
