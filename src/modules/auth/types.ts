export type OAuthProvider = "google" | "github";

export interface OidcFlowState {
  provider: OAuthProvider;
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectTo: string;
}

export interface NormalizedOAuthProfile {
  provider: OAuthProvider;
  providerAccountId: string;
  email: string;
  emailVerified: boolean;
  name: string;
  avatarUrl: string | null;
  accessToken: string;
  refreshToken: string | null;
  expiresAt: Date | null;
}

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  avatarUrl: string | null;
}

export interface AuthenticatedSession {
  user: AuthUser;
  sessionId: string;
  expiresAt: Date;
}