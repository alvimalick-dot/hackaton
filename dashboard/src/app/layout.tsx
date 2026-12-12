import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { EventDrawerProvider } from "@/components/EventDrawer";
import Shell from "@/components/Shell";
import "./globals.css";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: "SENTINEL AI",
  description: "Autonomous endpoint investigation & response",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}>
      <body className="min-h-full bg-slate-950 text-slate-100">
        <EventDrawerProvider>
          <Shell>{children}</Shell>
        </EventDrawerProvider>
      </body>
    </html>
  );
}
