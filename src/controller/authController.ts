import { status as GrpcStatus } from '@grpc/grpc-js';
import jwt, { JwtPayload, TokenExpiredError } from 'jsonwebtoken';
import { env } from '../config/env';
import { logger } from '../observability/logger';

/**
 * Token contract (issued by the User Service):
 *   claims  { id, role, typ }   typ is 'access' or 'refresh'
 *   access  tokens: JWT_ACCESS_SECRET, refresh tokens: JWT_REFRESH_SECRET
 */
type Role = 'user' | 'admin';

interface TokenClaims extends JwtPayload {
  id: string;
  role: Role;
  typ: 'access' | 'refresh';
}

interface GrpcError {
  code: GrpcStatus;
  message: string;
}

type Callback<T> = (error: GrpcError | null, result?: T) => void;

const ACCESS_TTL = '15m';
const REFRESH_TTL = '7d';

/** Verifies signature, expiry and token type; throws a GrpcError otherwise. */
function verify(token: string, secret: string, expectedType: TokenClaims['typ']): TokenClaims {
  let claims: TokenClaims;
  try {
    claims = jwt.verify(token, secret) as TokenClaims;
  } catch (e) {
    throw {
      code: GrpcStatus.UNAUTHENTICATED,
      message: e instanceof TokenExpiredError ? 'Token expired' : 'Invalid token',
    } satisfies GrpcError;
  }
  if (claims.typ !== expectedType || !claims.id || !claims.role) {
    throw { code: GrpcStatus.UNAUTHENTICATED, message: 'Invalid token' } satisfies GrpcError;
  }
  return claims;
}

function toGrpcError(e: unknown): GrpcError {
  if (e && typeof e === 'object' && 'code' in e && 'message' in e) return e as GrpcError;
  logger.error('Unexpected auth error:', (e as Error)?.message);
  return { code: GrpcStatus.INTERNAL, message: 'Authentication failed' };
}

export class Authcontroller {
  /** Validates an access token and, if given, the role it must carry. */
  isAuthenticated = async (
    call: { request: { token: string; requiredRole?: string } },
    callback: Callback<{ user_id: string; role: string }>,
  ): Promise<void> => {
    try {
      const { token, requiredRole } = call.request;
      if (!token) {
        throw {
          code: GrpcStatus.UNAUTHENTICATED,
          message: 'Token is required',
        } satisfies GrpcError;
      }
      const claims = verify(token, env.JWT_ACCESS_SECRET, 'access');
      if (requiredRole && claims.role !== requiredRole) {
        throw {
          code: GrpcStatus.PERMISSION_DENIED,
          message: 'Insufficient role',
        } satisfies GrpcError;
      }
      // Field names follow auth.proto (keepCase): user_id, not userId.
      callback(null, { user_id: claims.id, role: claims.role });
    } catch (e) {
      callback(toGrpcError(e));
    }
  };

  /** Exchanges a valid refresh token for a new access/refresh pair (rotation). */
  refreshToken = async (
    call: { request: { token: string } },
    callback: Callback<{ access_token: string; refresh_token: string }>,
  ): Promise<void> => {
    try {
      const claims = verify(call.request.token, env.JWT_REFRESH_SECRET, 'refresh');
      // Only end users have refresh tokens; admins sign in again.
      if (claims.role !== 'user') {
        throw {
          code: GrpcStatus.PERMISSION_DENIED,
          message: 'Refresh not allowed',
        } satisfies GrpcError;
      }
      const base = { id: claims.id, role: claims.role };
      callback(null, {
        access_token: jwt.sign({ ...base, typ: 'access' }, env.JWT_ACCESS_SECRET, {
          expiresIn: ACCESS_TTL,
        }),
        refresh_token: jwt.sign({ ...base, typ: 'refresh' }, env.JWT_REFRESH_SECRET, {
          expiresIn: REFRESH_TTL,
        }),
      });
    } catch (e) {
      callback(toGrpcError(e));
    }
  };
}
