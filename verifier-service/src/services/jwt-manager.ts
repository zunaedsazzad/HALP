/**
 * Session tokens (G-9).
 *
 * HS256 with a REQUIRED JWT_SECRET of at least 32 bytes (secrets.ts; NODE_ENV=development
 * falls back to a random per-process secret with a loud warning, never a constant).
 * Every token carries iss = aud = VERIFIER_DOMAIN, a random jti, iat and a short exp
 * (15 minutes by default). verify() pins the algorithm, issuer and audience and requires
 * jti and exp, so a token minted for another verifier, with `alg: none`, without expiry, or
 * signed with any other key is rejected.
 *
 * Only this verifier checks its tokens today, so a shared-secret MAC is enough. If third
 * parties must verify them, switch to EdDSA with a `kid` (see docs/defect-remediation-plan.md).
 */
import * as jwt from 'jsonwebtoken';
import { randomUUID } from 'crypto';
import { loadSecret, LoadedSecret } from './secrets';
import { verifierDomain } from './verifier-domain';

export const DEFAULT_TTL_SECONDS = 15 * 60;
const ALG = 'HS256' as const;

export interface SessionClaims {
  /** subject: the session pseudonym */
  sub: string;
  [claim: string]: unknown;
}

export class JwtManager {
  private secret: LoadedSecret | undefined;

  constructor(private readonly env: NodeJS.ProcessEnv = process.env, private readonly domain?: string) {}

  /** Load (or fail on) the secret now; app.ts calls this at startup. */
  init(): void {
    if (!this.secret) this.secret = loadSecret('JWT_SECRET', this.env);
  }

  private key(): string {
    this.init();
    return this.secret!.value;
  }

  private iss(): string {
    return this.domain ?? verifierDomain();
  }

  sign(claims: SessionClaims, ttlSeconds: number = DEFAULT_TTL_SECONDS): string {
    if (!claims || typeof claims.sub !== 'string' || claims.sub.length === 0) throw new Error('jwt: sub is required');
    if (!(ttlSeconds > 0 && ttlSeconds <= 3600)) throw new Error('jwt: ttl must be in (0, 3600] seconds');
    const { iss: _i, aud: _a, exp: _e, jti: _j, iat: _t, nbf: _n, ...rest } = claims as Record<string, unknown>;
    return jwt.sign(rest, this.key(), {
      algorithm: ALG,
      issuer: this.iss(),
      audience: this.iss(),
      expiresIn: ttlSeconds,
      jwtid: randomUUID(),
    });
  }

  /** Returns the verified claims, or null for ANY failure (signature, alg, iss, aud, exp, missing jti). */
  verify(token: unknown): (jwt.JwtPayload & { sub: string; jti: string; exp: number }) | null {
    if (typeof token !== 'string' || token.length === 0 || token.length > 4096) return null;
    try {
      const payload = jwt.verify(token, this.key(), {
        algorithms: [ALG],
        issuer: this.iss(),
        audience: this.iss(),
        clockTolerance: 5,
      });
      if (typeof payload !== 'object' || payload === null) return null;
      if (typeof payload.jti !== 'string' || typeof payload.exp !== 'number' || typeof payload.sub !== 'string') return null;
      return payload as jwt.JwtPayload & { sub: string; jti: string; exp: number };
    } catch {
      return null;
    }
  }
}

export default new JwtManager();
