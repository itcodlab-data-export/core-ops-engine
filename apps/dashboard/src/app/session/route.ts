import { signIn, signOut } from "@/lib/proxy";

export const dynamic = "force-dynamic";
export const POST = (req: Request) => signIn(req);
export const DELETE = (req: Request) => signOut(req);
