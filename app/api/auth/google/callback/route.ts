import { NextRequest } from "next/server";
import { AuthController } from "@/modules/auth/controller";

const controller = new AuthController();

export async function GET(req: NextRequest) {
  return controller.handleGoogleCallback(req);
}