import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Project Sentinel — AI Self-Healing Ops Dashboard",
  description: "Autonomous AIOps & Runtime Security Command Center",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
