import type { Metadata } from "next";
import { ReconciliationScreen } from "@/components/screens/reconciliation";

export const metadata: Metadata = { title: "Reconciliation" };
export default function Page() {
  return <ReconciliationScreen />;
}
