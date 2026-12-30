import type { Metadata } from "next";
import { GatesScreen } from "@/components/screens/gates";

export const metadata: Metadata = { title: "Gates" };
export default function Page() {
  return <GatesScreen />;
}
