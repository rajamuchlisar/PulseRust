interface ErrorPanelProps {
  message: string;
  code?: string;
  onDismiss?: () => void;
}

export function ErrorPanel({ message, code, onDismiss }: ErrorPanelProps) {
  return (
    <div className="alert-banner error space-between" role="alert">
      <div>
        {code && (
          <strong className="tabular" style={{ marginRight: 8 }}>
            [{code}]
          </strong>
        )}
        <span>{message}</span>
      </div>
      {onDismiss && (
        <button type="button" className="btn" onClick={onDismiss}>
          Dismiss
        </button>
      )}
    </div>
  );
}
