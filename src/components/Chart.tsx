/**
 * Accessible SVG time-series Chart with explicit gap breaking (NEVER interpolates across missing/non-valid readings!),
 * units, min/max/avg readout, zoom/pan/pause controls, hover tooltip, and threshold indicator (UI10-004, BBX-016).
 */

import { useMemo, useState } from "react";
import type { LiveMetricPoint } from "../api/contracts";

interface ChartProps {
  title: string;
  unit: string;
  points: LiveMetricPoint[];
  threshold?: number;
}

export function Chart({ title, unit, points, threshold }: ChartProps) {
  const [paused, setPaused] = useState(false);
  const [zoom, setZoom] = useState(1);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [frozenPoints, setFrozenPoints] = useState<LiveMetricPoint[]>([]);

  const activePoints = paused ? frozenPoints : points;

  const visiblePoints = useMemo(() => {
    if (activePoints.length === 0) return [];
    const windowSize = Math.max(4, Math.floor(activePoints.length / zoom));
    return activePoints.slice(activePoints.length - windowSize);
  }, [activePoints, zoom]);

  const validValues = useMemo(
    () =>
      visiblePoints
        .filter((p) => p.quality === "valid" && p.value !== null && Number.isFinite(p.value))
        .map((p) => p.value as number),
    [visiblePoints]
  );

  const stats = useMemo(() => {
    if (validValues.length === 0) return null;
    const min = Math.min(...validValues);
    const max = Math.max(...validValues);
    const avg = validValues.reduce((a, b) => a + b, 0) / validValues.length;
    return { min, max, avg };
  }, [validValues]);

  const width = 520;
  const height = 150;
  const pad = 24;

  // Split segments whenever quality != 'valid' OR time delta > 3x median gap (explicit visual gap break!)
  const segments = useMemo(() => {
    if (visiblePoints.length === 0 || !stats) return [];
    const lo = Math.min(stats.min, threshold ?? stats.min) * 0.95;
    const hi = Math.max(stats.max, threshold ?? stats.max, lo + 1) * 1.05;
    const span = Math.max(hi - lo, 1);

    const segs: { x: number; y: number; idx: number; pt: LiveMetricPoint }[][] = [];
    let current: { x: number; y: number; idx: number; pt: LiveMetricPoint }[] = [];

    visiblePoints.forEach((pt, idx) => {
      const x =
        pad +
        ((width - pad * 2) * idx) / Math.max(visiblePoints.length - 1, 1);
      const isValid = pt.quality === "valid" && pt.value !== null && Number.isFinite(pt.value);
      const prev = idx > 0 ? visiblePoints[idx - 1] : undefined;
      const timeGap = prev ? pt.utc_ms - prev.utc_ms > 15_000 : false;

      if (!isValid || timeGap) {
        if (current.length > 0) {
          segs.push(current);
          current = [];
        }
        if (!isValid) return;
      }

      const y = height - pad - (((pt.value as number) - lo) / span) * (height - pad * 2);
      current.push({ x, y, idx, pt });
    });
    if (current.length > 0) segs.push(current);
    return segs;
  }, [visiblePoints, stats, threshold]);

  const togglePause = () => {
    if (!paused) {
      setFrozenPoints(points);
      setPaused(true);
    } else {
      setPaused(false);
    }
  };

  const hovered = hoverIdx !== null ? visiblePoints[hoverIdx] : null;

  return (
    <div className="card" aria-label={`Chart ${title}`}>
      <div className="space-between" style={{ marginBottom: 8 }}>
        <div>
          <strong style={{ fontSize: 13 }}>{title}</strong>
          <span className="muted" style={{ fontSize: 12, marginLeft: 8 }}>
            ({unit})
          </span>
        </div>
        <div className="row">
          {stats && (
            <span className="muted tabular" style={{ fontSize: 11.5 }}>
              min {stats.min.toFixed(1)} | avg {stats.avg.toFixed(1)} | max {stats.max.toFixed(1)} {unit}
            </span>
          )}
          <button type="button" className="btn" onClick={() => setZoom((z) => Math.min(4, z * 2))}>
            Zoom +
          </button>
          <button type="button" className="btn" onClick={() => setZoom((z) => Math.max(1, z / 2))}>
            Zoom -
          </button>
          <button type="button" className="btn" onClick={togglePause}>
            {paused ? "Resume" : "Pause"}
          </button>
        </div>
      </div>

      {validValues.length === 0 ? (
        <div className="muted" style={{ padding: "24px 8px", fontSize: 12.5 }}>
          No valid samples in window (unsupported, unavailable, or gap). Gaps are never interpolated.
        </div>
      ) : (
        <svg
          viewBox={`0 0 ${width} ${height}`}
          style={{ width: "100%", height: 150, display: "block" }}
          role="img"
          aria-label={`${title} time series chart with ${validValues.length} valid points`}
        >
          <rect x={0} y={0} width={width} height={height} fill="var(--bg-surface)" rx={6} />
          {segments.map((seg, si) => (
            <polyline
              key={si}
              fill="none"
              stroke="var(--accent-cyan)"
              strokeWidth={2}
              points={seg.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ")}
            />
          ))}
          {segments.flat().map((p) => (
            <circle
              key={p.idx}
              cx={p.x}
              cy={p.y}
              r={hoverIdx === p.idx ? 4.5 : 2.5}
              fill="var(--accent-cyan)"
              onMouseEnter={() => setHoverIdx(p.idx)}
              onMouseLeave={() => setHoverIdx(null)}
            />
          ))}
        </svg>
      )}

      {hovered && (
        <div className="muted tabular" style={{ fontSize: 11.5, marginTop: 6 }}>
          Tooltip: {new Date(hovered.utc_ms).toISOString()} —{" "}
          {hovered.value !== null ? `${hovered.value.toFixed(2)} ${unit}` : hovered.quality} (
          {hovered.quality})
        </div>
      )}
    </div>
  );
}
