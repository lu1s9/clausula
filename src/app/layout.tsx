import type { Metadata } from "next";
import { IBM_Plex_Mono, IBM_Plex_Sans, Newsreader } from "next/font/google";
import type { ReactNode } from "react";
import "./globals.css";

const newsreader = Newsreader({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  style: ["normal", "italic"],
  variable: "--font-editorial",
  display: "swap",
});

const ibmPlexSans = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-sans",
  display: "swap",
});

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "§ Cláusula — Asistente GRC de Cumplimiento y Auditoría",
  description:
    "Sistema RAG Híbrido y RAG Agéntico para Gobernanza, Riesgo y Cumplimiento (GRC) con Pre-Filtering ACL en SQL, controles OWASP LLM y registro de auditoría sin PII.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html
      lang="es"
      className={`dark ${newsreader.variable} ${ibmPlexSans.variable} ${ibmPlexMono.variable}`}
    >
      <body className="min-h-screen bg-[#0E0E0D] font-sans text-[#EAE6DF] antialiased selection:bg-[#C89B3C]/25 selection:text-[#F5E6C4]">
        {children}
      </body>
    </html>
  );
}
