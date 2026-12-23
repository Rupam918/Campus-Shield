import { render, screen } from "@testing-library/react";
import { SevChip, Kpi, RiskBar, Empty } from "./ui";
import { pseudonym } from "../lib/store";
import { riskColor, fmtBytes } from "../lib/api";

describe("ui components", () => {
  it("renders a severity chip with its class", () => { render(<SevChip s="critical" />); expect(screen.getByText("critical")).toHaveClass("sev-critical"); });
  it("shows placeholder for a missing KPI value", () => { render(<Kpi label="Open alerts" value={null} />); expect(screen.getByText("--")).toBeInTheDocument(); expect(screen.getByText("Open alerts")).toBeInTheDocument(); });
  it("clamps the risk bar at 100%", () => { const { container } = render(<RiskBar value={250} />); expect(((container.firstChild as HTMLElement).firstChild as HTMLElement).style.width).toBe("100%"); });
  it("renders empty state", () => { render(<Empty>nothing here</Empty>); expect(screen.getByText("nothing here")).toBeInTheDocument(); });
});
describe("helpers", () => {
  it("pseudonyms are stable and hide the name", () => { expect(pseudonym("rahul.cse")).toBe(pseudonym("rahul.cse")); expect(pseudonym("rahul.cse")).not.toContain("rahul"); expect(pseudonym("a")).not.toBe(pseudonym("b")); });
  it("maps risk to severity colours", () => { expect(riskColor(95)).toBe("#F43F5E"); expect(riskColor(10)).toBe("#22C55E"); });
  it("formats bytes", () => { expect(fmtBytes(1_200_000_000)).toBe("1.20 GB"); expect(fmtBytes(2048)).toBe("2 KB"); });
});
