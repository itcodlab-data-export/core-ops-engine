import type { Metadata } from "next";
import { ApprovalsScreen } from "@/components/screens/approvals";

export const metadata: Metadata = { title: "Approvals" };
export default function Page() {
  return <ApprovalsScreen />;
}
