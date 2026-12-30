import type { Metadata } from "next";
import { OpsScreen } from "@/components/screens/ops";

export const metadata: Metadata = { title: "Operations" };
export default function Page() {
  return <OpsScreen />;
}
