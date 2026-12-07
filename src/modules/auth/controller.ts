import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";
import { AuthService } from "./service";
import {
  oauthCallbackQuerySchema,
  oidcFlowCookieSchema,
  sanitizeRedirectPath,
} from "./validations";

const GOOGLE_FLOW_COOKIE = "hl_oauth_google";
export const SESSION_COOKIE_NAME = "hl_session";

const isProd = process.env.NODE_ENV === "production";

export class AuthController {
  constructor(private readonly service = new AuthService()) {}

  async startGoogleAuth(req: NextRequest): Promise<NextResponse> {
    const redirectTo = sanitizeRedirectPath(
      req.nextUrl.searchParams.get("next")
    );

    const { authorizationUrl, flowState } =
      this.service.initiateGoogleLogin(redirectTo);

    const cookieStore = await cookies();
    cookieStore.set(GOOGLE_FLOW_COOKIE, JSON.stringify(flowState), {
      httpOnly: true,
      sameSite: "lax",
      secure: isProd,
      path: "/",
      maxAge: 60 * 10, // 10 minutes
    });

    return NextResponse.redirect(authorizationUrl);
  }

  async handleGoogleCallback(req: NextRequest): Promise<NextResponse> {
    const cookieStore = await cookies();
    const rawFlowCookie = cookieStore.get(GOOGLE_FLOW_COOKIE)?.value;
    cookieStore.delete(GOOGLE_FLOW_COOKIE);

    const providerError = req.nextUrl.searchParams.get("error");
    if (providerError) {
      return NextResponse.redirect(
        new URL(`/?auth_error=${encodeURIComponent(providerError)}`, req.url)
      );
    }

    const parsedQuery = oauthCallbackQuerySchema.safeParse({
      code: req.nextUrl.searchParams.get("code"),
      state: req.nextUrl.searchParams.get("state"),
    });

    if (!parsedQuery.success || !rawFlowCookie) {
      return NextResponse.json(
        { error: "Invalid OAuth callback request" },
        { status: 400 }
      );
    }

    let parsedCookie;
    try {
      parsedCookie = oidcFlowCookieSchema.safeParse(
        JSON.parse(rawFlowCookie)
      );
    } catch {
      return NextResponse.json(
        { error: "Malformed OAuth state cookie" },
        { status: 400 }
      );
    }

    if (!parsedCookie.success) {
      return NextResponse.json(
        { error: "Invalid OAuth state cookie" },
        { status: 400 }
      );
    }

    try {
      const { rawSessionToken, expiresAt, redirectTo } =
        await this.service.handleGoogleCallback({
          code: parsedQuery.data.code,
          state: parsedQuery.data.state,
          flowState: parsedCookie.data,
        });

      cookieStore.set(SESSION_COOKIE_NAME, rawSessionToken, {
        httpOnly: true,
        sameSite: "lax",
        secure: isProd,
        path: "/",
        expires: expiresAt,
      });

      return NextResponse.redirect(new URL(redirectTo, req.url));
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Authentication failed";
      return NextResponse.json({ error: message }, { status: 401 });
    }
  }

  async logout(): Promise<NextResponse> {
    const cookieStore = await cookies();
    const rawToken = cookieStore.get(SESSION_COOKIE_NAME)?.value;
    await this.service.revokeSession(rawToken);
    cookieStore.delete(SESSION_COOKIE_NAME);
    return NextResponse.json({ ok: true });
  }
}