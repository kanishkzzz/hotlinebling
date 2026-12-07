import { z } from "zod";

export const oauthCallbackQuerySchema = z.object({
  code: z.string().min(1, "Missing authorization code"),
  state: z.string().min(1, "Missing OAuth state"),
});

export const oidcFlowCookieSchema = z.object({
  provider: z.enum(["google", "github"]),
  state: z.string().min(16),
  nonce: z.string().min(16),
  codeVerifier: z.string().min(32),
  redirectTo: z.string().startsWith("/").default("/"),
});

export const googleIdTokenClaimsSchema = z.object({
  sub: z.string().min(1),
  email: z.string().email(),
  email_verified: z.boolean().optional().default(false),
  name: z.string().optional(),
  picture: z.string().url().optional(),
  nonce: z.string().min(1),
});

export function sanitizeRedirectPath(raw: string | null): string {
  if (!raw || !raw.startsWith("/") || raw.startsWith("//")) {
    return "/";
  }
  return raw;
}