import crypto from "node:crypto";
import {
  buildGoogleAuthorizationUrl,
  exchangeAndVerifyGoogleCode,
  generatePkceAndFlowSecrets,
} from "./oidc";
import { AuthRepository } from "./repository";
import type {
  AuthenticatedSession,
  NormalizedOAuthProfile,
  OidcFlowState,
} from "./types";

const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 14; // 14 days

function hashSessionToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken).digest("hex");
}

export class AuthService {
  constructor(private readonly repo = new AuthRepository()) {}

  initiateGoogleLogin(redirectTo: string): {
    authorizationUrl: string;
    flowState: OidcFlowState;
  } {
    const { state, nonce, codeVerifier, codeChallenge } =
      generatePkceAndFlowSecrets();

    const authorizationUrl = buildGoogleAuthorizationUrl({
      state,
      nonce,
      codeChallenge,
    });

    return {
      authorizationUrl,
      flowState: {
        provider: "google",
        state,
        nonce,
        codeVerifier,
        redirectTo,
      },
    };
  }

  async handleGoogleCallback(params: {
    code: string;
    state: string;
    flowState: OidcFlowState;
  }): Promise<{
    rawSessionToken: string;
    expiresAt: Date;
    redirectTo: string;
  }> {
    if (
      params.flowState.provider !== "google" ||
      params.state !== params.flowState.state
    ) {
      throw new Error("Invalid OAuth state");
    }

    const profile = await exchangeAndVerifyGoogleCode({
      code: params.code,
      codeVerifier: params.flowState.codeVerifier,
      expectedNonce: params.flowState.nonce,
    });

    const userId = await this.upsertUserFromOAuthProfile(profile);
    const { rawSessionToken, expiresAt } = await this.issueSession(userId);

    return {
      rawSessionToken,
      expiresAt,
      redirectTo: params.flowState.redirectTo,
    };
  }

  // Reused by both Google and future GitHub OAuth flows
  async upsertUserFromOAuthProfile(
    profile: NormalizedOAuthProfile
  ): Promise<string> {
    const existingAccount = await this.repo.findAccountByProvider(
      profile.provider,
      profile.providerAccountId
    );

    if (existingAccount) {
      await this.repo.updateAccountTokens(existingAccount.id, profile);
      return existingAccount.userId;
    }

    const existingUser = await this.repo.findUserByEmail(profile.email);
    if (existingUser) {
      if (!profile.emailVerified) {
        throw new Error(
          "Cannot link unverified OAuth email to an existing account"
        );
      }
      await this.repo.linkAccountToExistingUser(existingUser.id, profile);
      return existingUser.id;
    }

    const createdUser = await this.repo.createUserWithAccount(profile);
    return createdUser.id;
  }

  private async issueSession(userId: string) {
    const rawSessionToken = crypto.randomBytes(32).toString("base64url");
    const tokenHash = hashSessionToken(rawSessionToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

    await this.repo.createSession({ userId, tokenHash, expiresAt });
    return { rawSessionToken, expiresAt };
  }

  async getSession(
    rawSessionToken: string | undefined
  ): Promise<AuthenticatedSession | null> {
    if (!rawSessionToken) return null;
    return this.repo.findActiveSessionByTokenHash(
      hashSessionToken(rawSessionToken)
    );
  }

  async revokeSession(rawSessionToken: string | undefined): Promise<void> {
    if (!rawSessionToken) return;
    await this.repo.deleteSessionByTokenHash(
      hashSessionToken(rawSessionToken)
    );
  }
}