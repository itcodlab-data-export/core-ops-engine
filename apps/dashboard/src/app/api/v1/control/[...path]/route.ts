import type { NextRequest } from "next/server";
import { COOKIE, forward } from "@/lib/proxy";

export const dynamic = "force-dynamic";
const handle = (req: NextRequest) => forward(req, req.cookies.get(COOKIE)?.value);
export { handle as GET, handle as POST };
