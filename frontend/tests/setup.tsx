import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";
import { push } from "./helpers";

afterEach(() => { push.mockClear(); cleanup(); vi.unstubAllGlobals(); window.localStorage.clear(); window.sessionStorage.clear(); });
vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
// The portal measures real glyphs, which jsdom can't draw. It is checked in a real browser by e2e/demo_walkthrough.py.
vi.mock("@/components/ui/glyph-portal", () => ({ default: ({ children }: { children: React.ReactNode }) => <div>{children}</div> }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", async () => { const router = { push: (await import("./helpers")).push }; return { usePathname: () => "/", useRouter: () => router }; });
