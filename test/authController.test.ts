import { status } from '@grpc/grpc-js';
import jwt from 'jsonwebtoken';
import { describe, expect, it } from 'vitest';
import { Authcontroller } from '../src/controller/authController';

const ACCESS = process.env.JWT_ACCESS_SECRET!;
const REFRESH = process.env.JWT_REFRESH_SECRET!;
const controller = new Authcontroller();

type Claims = { id: string; role: string; typ: string };
const sign = (
  claims: Partial<Claims>,
  secret: string,
  expiresIn: jwt.SignOptions['expiresIn'] = '5m',
) => jwt.sign(claims, secret, { expiresIn });

/** Calls a callback-style handler and resolves with { error, result }. */
function invoke<Req, Res>(
  handler: (call: { request: Req }, cb: (e: unknown, r?: Res) => void) => Promise<void>,
  request: Req,
) {
  return new Promise<{ error: { code: number; message: string } | null; result?: Res }>(
    (resolve) => {
      void handler({ request }, (error, result) =>
        resolve({ error: error as { code: number; message: string } | null, result }),
      );
    },
  );
}

describe('IsAuthenticated', () => {
  const isAuthenticated = (token: string, requiredRole?: string) =>
    invoke(controller.isAuthenticated, { token, requiredRole });

  it('accepts a valid access token and returns user_id and role', async () => {
    const { error, result } = await isAuthenticated(
      sign({ id: 'u1', role: 'user', typ: 'access' }, ACCESS),
    );
    expect(error).toBeNull();
    expect(result).toEqual({ user_id: 'u1', role: 'user' });
  });

  it('rejects a missing token', async () => {
    const { error } = await isAuthenticated('');
    expect(error?.code).toBe(status.UNAUTHENTICATED);
  });

  it('rejects a refresh token used as an access token', async () => {
    // Same claims, but signed as a refresh token: wrong secret and wrong typ.
    const { error } = await isAuthenticated(
      sign({ id: 'u1', role: 'user', typ: 'refresh' }, REFRESH),
    );
    expect(error).toMatchObject({ code: status.UNAUTHENTICATED, message: 'Invalid token' });
  });

  it('rejects a token with typ=refresh even if signed with the access secret', async () => {
    const { error } = await isAuthenticated(
      sign({ id: 'u1', role: 'user', typ: 'refresh' }, ACCESS),
    );
    expect(error?.code).toBe(status.UNAUTHENTICATED);
  });

  it('rejects a token signed with another secret', async () => {
    const { error } = await isAuthenticated(
      sign({ id: 'u1', role: 'user', typ: 'access' }, 'some-other-secret-0123456'),
    );
    expect(error).toMatchObject({ code: status.UNAUTHENTICATED, message: 'Invalid token' });
  });

  it('reports an expired token as expired', async () => {
    const { error } = await isAuthenticated(
      sign({ id: 'u1', role: 'user', typ: 'access' }, ACCESS, -10),
    );
    expect(error).toMatchObject({ code: status.UNAUTHENTICATED, message: 'Token expired' });
  });

  it('rejects tokens missing the id or role claim', async () => {
    for (const claims of [
      { role: 'user', typ: 'access' },
      { id: 'u1', typ: 'access' },
    ]) {
      const { error } = await isAuthenticated(sign(claims, ACCESS));
      expect(error?.code).toBe(status.UNAUTHENTICATED);
    }
  });

  it('enforces the required role', async () => {
    const userToken = sign({ id: 'u1', role: 'user', typ: 'access' }, ACCESS);
    const adminToken = sign({ id: 'a1', role: 'admin', typ: 'access' }, ACCESS);
    expect((await isAuthenticated(userToken, 'admin')).error?.code).toBe(status.PERMISSION_DENIED);
    expect((await isAuthenticated(adminToken, 'admin')).result).toEqual({
      user_id: 'a1',
      role: 'admin',
    });
  });
});

describe('RefreshToken', () => {
  const refresh = (token: string) => invoke(controller.refreshToken, { token });

  it('rotates: returns a new access and refresh pair for a user', async () => {
    const { error, result } = await refresh(
      sign({ id: 'u1', role: 'user', typ: 'refresh' }, REFRESH, '7d'),
    );
    expect(error).toBeNull();
    const access = jwt.verify(result!.access_token, ACCESS) as Claims;
    const next = jwt.verify(result!.refresh_token, REFRESH) as Claims;
    expect(access).toMatchObject({ id: 'u1', role: 'user', typ: 'access' });
    expect(next).toMatchObject({ id: 'u1', role: 'user', typ: 'refresh' });
  });

  it('issues short-lived access tokens (15 minutes)', async () => {
    const { result } = await refresh(sign({ id: 'u1', role: 'user', typ: 'refresh' }, REFRESH));
    const { iat, exp } = jwt.decode(result!.access_token) as { iat: number; exp: number };
    expect(exp - iat).toBe(15 * 60);
  });

  it('rejects an access token presented as a refresh token', async () => {
    const { error } = await refresh(sign({ id: 'u1', role: 'user', typ: 'access' }, ACCESS));
    expect(error?.code).toBe(status.UNAUTHENTICATED);
  });

  it('does not refresh admin sessions', async () => {
    const { error } = await refresh(sign({ id: 'a1', role: 'admin', typ: 'refresh' }, REFRESH));
    expect(error?.code).toBe(status.PERMISSION_DENIED);
  });

  it('rejects garbage', async () => {
    const { error } = await refresh('not-a-jwt');
    expect(error?.code).toBe(status.UNAUTHENTICATED);
  });
});
