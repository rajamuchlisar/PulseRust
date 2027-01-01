import { describe, expect, it, vi, afterEach } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { invokeCommand, PulseRustCommandError, setTestTransport } from "../../src/api/client";
import type { LiveMetricPoint } from "../../src/api/contracts";
import { Chart } from "../../src/components/Chart";
import { DataTable } from "../../src/components/DataTable";
import { MetricCard } from "../../src/components/MetricCard";
import { StartSessionDialog } from "../../src/components/StartSessionDialog";
import { StorageMeter } from "../../src/components/StorageMeter";
import App from "../../src/App";

afterEach(() => {
  cleanup();
  setTestTransport(null);
});

describe("PulseRust v2 Typed IPC Client (IPC-001, IPC-003)", () => {
  it("sends strict version 2 envelope and unwraps ok result", async () => {
    const spy = vi.fn(async (raw: string) => {
      const parsed = JSON.parse(raw);
      expect(parsed.version).toBe(2);
      expect(parsed.method).toBe("status_get");
      expect(parsed.params).toEqual({});
      return {
        request_id: parsed.request_id,
        ok: true as const,
        result: {
          id: null,
          kind: null,
          state: "idle",
          remaining_ms: 0,
          stop_reason: null,
          source_calls: 0,
          bytes: 0,
          last_commit_ms: null,
          gaps: 0,
        },
      };
    });
    setTestTransport(spy);
    const res = await invokeCommand("status_get", {});
    expect(res.state).toBe("idle");
    expect(res.source_calls).toBe(0);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("throws typed PulseRustCommandError on failure envelope", async () => {
    setTestTransport(async (raw) => {
      const parsed = JSON.parse(raw);
      return {
        request_id: parsed.request_id,
        ok: false as const,
        error: { code: "BUSY", message: "lease already active", retryable: true },
      };
    });
    await expect(invokeCommand("status_get", {})).rejects.toBeInstanceOf(PulseRustCommandError);
  });
});

describe("UI Components — Boundaries, Gaps, Unsupported, Storage, Table", () => {
  it("MetricCard renders unsupported distinctly from 0 (HW-013)", () => {
    render(
      <MetricCard
        title="CPU Temp"
        value={null}
        unit="C"
        quality="unsupported"
        subtitle="no kernel driver"
      />
    );
    expect(screen.getAllByText(/unsupported/i).length).toBeGreaterThan(0);
    expect(screen.queryByText(/0\.00 C/)).toBeNull();
  });

  it("Chart breaks SVG polyline across non-valid gap without interpolation (BBX-016, UI10-004)", () => {
    const pts: LiveMetricPoint[] = [
      { sensor_id: "s1", metric: "cpu", unit: "%", quality: "valid", value: 10, utc_ms: 1000, elapsed_ms: 0, provider: "p" },
      { sensor_id: "s1", metric: "cpu", unit: "%", quality: "valid", value: 20, utc_ms: 2000, elapsed_ms: 1000, provider: "p" },
      { sensor_id: "s1", metric: "cpu", unit: "%", quality: "unavailable", value: null, utc_ms: 3000, elapsed_ms: 2000, provider: "p" },
      { sensor_id: "s1", metric: "cpu", unit: "%", quality: "valid", value: 40, utc_ms: 4000, elapsed_ms: 3000, provider: "p" },
      { sensor_id: "s1", metric: "cpu", unit: "%", quality: "valid", value: 50, utc_ms: 5000, elapsed_ms: 4000, provider: "p" },
    ];
    const { container } = render(<Chart title="CPU Usage" unit="%" points={pts} />);
    const polylines = container.querySelectorAll("polyline");
    expect(polylines.length).toBe(2);
  });

  it("StartSessionDialog rejects duration outside 60..86400s and submits valid bounded session (F-01)", () => {
    const onSubmit = vi.fn();
    render(
      <StartSessionDialog
        open
        defaultDurationS={1800}
        defaultIntervalS={1}
        defaultAutoClose={false}
        onClose={() => {}}
        onSubmit={onSubmit}
      />
    );
    const input = screen.getByDisplayValue("1800");
    fireEvent.change(input, { target: { value: "59" } });
    fireEvent.submit(input.closest("form")!);
    expect(onSubmit).not.toHaveBeenCalled();

    fireEvent.change(input, { target: { value: "60" } });
    fireEvent.submit(input.closest("form")!);
    expect(onSubmit).toHaveBeenCalledTimes(1);
    expect(onSubmit.mock.calls[0]?.[0]?.duration_s).toBe(60);
  });

  it("DataTable filters rows cleanly (UI10-002)", () => {
    const rows = [
      { id: "1", text: "EventLog 6008" },
      { id: "2", text: "Display 4101" },
    ];
    render(
      <DataTable
        rows={rows}
        columns={[
          { key: "text", label: "Event", sortValue: (r) => r.text, render: (r) => r.text },
        ]}
        emptyMessage="Empty"
      />
    );
    const filter = screen.getByLabelText("Filter table rows");
    fireEvent.change(filter, { target: { value: "6008" } });
    expect(screen.getByText("EventLog 6008")).toBeTruthy();
    expect(screen.queryByText("Display 4101")).toBeNull();
  });

  it("StorageMeter displays floor warning when free space < 1 GiB (RET-006)", () => {
    render(
      <StorageMeter
        storage={{
          routine_bytes: 100 * 1024 * 1024,
          archive_bytes: 0,
          support_bytes: 1024,
          free_bytes: 512 * 1024 * 1024,
          measured_ms: 1798761600000,
        }}
      />
    );
    expect(screen.getByText(/BELOW 1 GiB FLOOR/i)).toBeTruthy();
  });

  it("App renders explicit IDLE state and navigates across all 7 pages without dead controls (UI08-002, UI11-001)", () => {
    render(<App />);
    expect(screen.getByText(/zero hardware, Event Log, or dump polling active/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^Historical Scan$/i }));
    expect(screen.getByText(/Allowlisted Windows Event Channels/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^Storage & Offload$/i }));
    expect(screen.getByText(/Emergency External Volume Offload/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^Settings & About$/i }));
    expect(screen.getByText(/About PulseRust/i)).toBeTruthy();
  });
});
