import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "Cláusula — GRC RAG & Compliance Workbench",
  description:
    "Sistema RAG Híbrido y Agentic RAG local para Gobernanza, Riesgo y Cumplimiento (GRC) con Pre-Filtering ACL, OWASP LLM Guardrails y Audit Logs.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="es" className="dark">
      <body className="min-h-screen bg-[#090d16] text-slate-100 antialiased selection:bg-cyan-500/30 selection:text-cyan-100">
        {children}
      </body>
    </html>
  );
}
