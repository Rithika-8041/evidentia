import type { Metadata } from "next";
import type { ReactNode } from "react";
import "@fontsource-variable/ibm-plex-sans";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/big-shoulders-display/800.css";
import "@fontsource/big-shoulders-display/900.css";
import "./globals.css";
import { Frame } from "@/components/Frame";

export const metadata: Metadata = { title: "Evidentia", description: "From Raw Signals to Verified Evidence." };

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" data-scroll-behavior="smooth">
      <body>
        <Frame>{children}</Frame>
      </body>
    </html>
  );
}
