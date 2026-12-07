import crypto from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { googleIdTokenClaimsSchema } from "./validations";
import type { NormalizedOAuthProfile } from "./types";

const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GOOGLE_JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/oauth2/v3/certs")
)

export function generatePkceAndFlowSecrets() {
  const state = crypto.randomBytes(24).toString("base64url");
  const nonce = crypto.randomBytes(24).toString("base64url");
  const codeVerifier = crypto.randomBytes(32).toString("base64url");
  const codeChallenge = crypto.createHash("sha256").update(codeVerifier).digest("base64url");

  return { state, nonce, codeVerifier, codeChallenge };
}

export function buildGoogleAuthorizationUrl( params: {
  state: string;
  nonce: string;
  codeChallenge: string;
}) : string {
  const url = new URL(GOOGLE_AUTH_URL);
  url.searchParams.set("client_id", process.env.GOOGLE_CLIENT_ID!);
  url.searchParams.set("redirect_uri", process.env.GOOGLE_REDIRECT_URI!);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid email profile");
  url.searchParams.set("state", params.state);
  url.searchParams.set("nonce", params.nonce);
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

export async function exchangeAndVerifyGoogleCode(params: {
  code: string;
  codeVerifier: string;
  expectedNonce: string;
}) : Promise<NormalizedOAuthProfile> {
  const tokenRes = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code: params.code,
      client_id: process.env.GOOGLE_CLIENT_ID!,
      client_secret: process.env.GOOGLE_CLIENT_SECRET!,
      redirect_uri: process.env.GOOGLE_REDIRECT_URI!,
      grant_type: "authorization_code",
      code_verifier: params.codeVerifier,
    })
  });

  if(!tokenRes.ok) {
    const errText = await tokenRes.text();
    throw new Error(`Google token exchange failed: ${errText}`);
  }

  const tokenJson = (await tokenRes.json()) as {
    access_token: string;
    id_token: string;
    refresh_token?: string;
    expires_in?: number;
  };

  if(!tokenJson.id_token) {
    throw new Error("Google token response missing id_token");
  }

  const { payload } = await jwtVerify(tokenJson.id_token, GOOGLE_JWKS, {
    audience: process.env.GOOGLE_CLIENT_ID,
    issuer: "https://accounts.google.com",
  });

  const claims = googleIdTokenClaimsSchema.parse(payload);
  if(claims.nonce !== params.expectedNonce) {
    throw new Error("Google ID token nonce does not match expected nonce");
  }
  
  const normalizedEmail = claims.email.trim().toLowerCase();

  return {
    provider: "google",
    providerAccountId: claims.sub,
    email: normalizedEmail,
    emailVerified: claims.email_verified,
    name: claims.name ?? "",
    avatarUrl: claims.picture ?? null,
    accessToken: tokenJson.access_token,
    refreshToken: tokenJson.refresh_token ?? null,
    expiresAt: tokenJson.expires_in ? new Date(Date.now() + tokenJson.expires_in * 1000) : null,
  }
}