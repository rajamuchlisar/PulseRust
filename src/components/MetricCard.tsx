import { QualityBadge } from "./QualityBadge";

interface MetricCardProps {
  title: string;
  value: number | null;
  unit: string;
  quality: string;
  subtitle?: string;
}

export function MetricCard({ title, value, unit, quality, subtitle }: MetricCardProps) {
  const isValid = quality.toLowerCase() === "valid" && value !== null && Number.isFinite(value);

  return (
    <div className="card" aria-label={title}>
      <div className="space-between" style={{ marginBottom: 8 }}>
        <span className="muted" style={{ fontSize: 12, fontWeight: 600 }}>
          {title}
        </span>
        <QualityBadge value={quality} />
      </div>
      <div className="tabular" style={{ fontSize: 22, fontWeight: 700 }}>
        {isValid ? `${value!.toFixed(2)} ${unit}` : `— (${quality})`}
      </div>
      {subtitle && (
        <div className="muted" style={{ fontSize: 11.5, marginTop: 6 }}>
          {subtitle}
        </div>
      )}
    </div>
  );
}
