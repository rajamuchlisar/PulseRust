import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  Lock,
  Slash,
} from "lucide-react";

interface QualityBadgeProps {
  value: string;
}

export function QualityBadge({ value }: QualityBadgeProps) {
  const norm = value.toLowerCase();
  if (norm === "valid" || norm === "supported" || norm === "complete" || norm === "healthy" || norm === "ok") {
    return (
      <span className="badge badge-healthy" aria-label={`Status: ${value}`}>
        <CheckCircle2 size={12} aria-hidden="true" />
        {value}
      </span>
    );
  }
  if (norm === "critical" || norm === "error" || norm === "failed" || norm === "denied") {
    return (
      <span className="badge badge-critical" aria-label={`Status: ${value}`}>
        {norm === "denied" ? <Lock size={12} aria-hidden="true" /> : <AlertCircle size={12} aria-hidden="true" />}
        {value}
      </span>
    );
  }
  if (norm === "warning" || norm === "partial" || norm === "interrupted" || norm === "stale") {
    return (
      <span className="badge badge-warning" aria-label={`Status: ${value}`}>
        <AlertTriangle size={12} aria-hidden="true" />
        {value}
      </span>
    );
  }
  if (norm === "unsupported" || norm === "not_found") {
    return (
      <span className="badge badge-muted" aria-label={`Status: ${value}`}>
        <Slash size={12} aria-hidden="true" />
        {value}
      </span>
    );
  }
  if (norm === "active" || norm === "starting" || norm === "finalizing" || norm === "stopping") {
    return (
      <span className="badge badge-cyan" aria-label={`Status: ${value}`}>
        <Info size={12} aria-hidden="true" />
        {value}
      </span>
    );
  }
  return (
    <span className="badge badge-muted" aria-label={`Status: ${value}`}>
      <HelpCircle size={12} aria-hidden="true" />
      {value}
    </span>
  );
}
