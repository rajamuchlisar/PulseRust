interface EmptyStateProps {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}

export function EmptyState({ title, description, actionLabel, onAction }: EmptyStateProps) {
  return (
    <div className="card" style={{ textAlign: "center", padding: "28px 20px" }}>
      <h3 style={{ margin: "0 0 6px 0", fontSize: 15 }}>{title}</h3>
      <p className="muted" style={{ margin: "0 0 14px 0", fontSize: 13 }}>
        {description}
      </p>
      {actionLabel && onAction && (
        <button type="button" className="btn btn-primary" onClick={onAction}>
          {actionLabel}
        </button>
      )}
    </div>
  );
}
