import type { Metadata } from "next";
import { ChannelsScreen } from "@/components/screens/channels";

export const metadata: Metadata = { title: "Channels" };
export default function Page() {
  return <ChannelsScreen />;
}
