import { AuthController } from "@/modules/auth/controller";

const controller = new AuthController();

export async function POST() {
  return controller.logout();
}