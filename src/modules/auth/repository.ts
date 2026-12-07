import { and, eq, gt } from "drizzle-orm";
import { db } from "../../index";
import { accounts, sessions, users } from "../../db/user.schema";
import type {
  AuthUser,
  AuthenticatedSession,
  NormalizedOAuthProfile,
  OAuthProvider,
} from "./types";

export class AuthRepository {
  async findAccountByProvider(
    provider: OAuthProvider,
    providerAccountId: string
  ) {
    const [account] = await db
      .select()
      .from(accounts)
      .where(
        and(
          eq(accounts.provider, provider),
          eq(accounts.providerAccountId, providerAccountId)
        )
      )
      .limit(1);

    return account ?? null;
  }

  async findUserByEmail(email: string): Promise<AuthUser | null> {
    const [user] = await db
      .select({
        id: users.id,
        email: users.email,
        name: users.name,
        avatarUrl: users.avatarUrl,
      })
      .from(users)
      .where(eq(users.email, email.toLowerCase()))
      .limit(1);

    return user ?? null;
  }

  async updateAccountTokens(
    accountId: string,
    profile: NormalizedOAuthProfile
  ): Promise<void> {
    await db
      .update(accounts)
      .set({
        accessToken: profile.accessToken,
        refreshToken: profile.refreshToken ?? undefined,
        expiresAt: profile.expiresAt,
      })
      .where(eq(accounts.id, accountId));
  }

  async linkAccountToExistingUser(
    userId: string,
    profile: NormalizedOAuthProfile
  ): Promise<void> {
    await db.insert(accounts).values({
      userId,
      provider: profile.provider,
      providerAccountId: profile.providerAccountId,
      accessToken: profile.accessToken,
      refreshToken: profile.refreshToken,
      expiresAt: profile.expiresAt,
    });
  }

  async createUserWithAccount(
    profile: NormalizedOAuthProfile
  ): Promise<AuthUser> {
    return db.transaction(async (tx) => {
      const [createdUser] = await tx
        .insert(users)
        .values({
          email: profile.email.toLowerCase(),
          name: profile.name,
          avatarUrl: profile.avatarUrl,
        })
        .returning({
          id: users.id,
          email: users.email,
          name: users.name,
          avatarUrl: users.avatarUrl,
        });

      await tx.insert(accounts).values({
        userId: createdUser.id,
        provider: profile.provider,
        providerAccountId: profile.providerAccountId,
        accessToken: profile.accessToken,
        refreshToken: profile.refreshToken,
        expiresAt: profile.expiresAt,
      });

      return createdUser;
    });
  }

  async createSession(params: {
    userId: string;
    tokenHash: string;
    expiresAt: Date;
  }): Promise<void> {
    await db.insert(sessions).values({
      userId: params.userId,
      tokenHash: params.tokenHash,
      expiresAt: params.expiresAt,
    });
  }

  async findActiveSessionByTokenHash(
    tokenHash: string
  ): Promise<AuthenticatedSession | null> {
    const [row] = await db
      .select({
        sessionId: sessions.id,
        expiresAt: sessions.expiresAt,
        user: {
          id: users.id,
          email: users.email,
          name: users.name,
          avatarUrl: users.avatarUrl,
        },
      })
      .from(sessions)
      .innerJoin(users, eq(sessions.userId, users.id))
      .where(
        and(
          eq(sessions.tokenHash, tokenHash),
          gt(sessions.expiresAt, new Date())
        )
      )
      .limit(1);

    return row ?? null;
  }

  async deleteSessionByTokenHash(tokenHash: string): Promise<void> {
    await db.delete(sessions).where(eq(sessions.tokenHash, tokenHash));
  }
}