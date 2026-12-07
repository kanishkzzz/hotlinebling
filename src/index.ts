import { neon } from "@neondatabase/serverless";
import { drizzle } from "drizzle-orm/neon-http";
import * as userSchema from "./db/user.schema";

const sql = neon(process.env.DATABASE_URL!);

export const db = drizzle({
  client: sql,
  schema: {
    ...userSchema,
  }
});

export * from "./db/user.schema";