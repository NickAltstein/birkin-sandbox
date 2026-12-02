import type { ExecutionReceipt } from "../lib/birkin-engine";

interface StatusBadgeProps {
  decision: ExecutionReceipt["decision"];
  compact?: boolean;
}

export function StatusBadge({ decision, compact = false }: StatusBadgeProps) {
  const isBlocked = decision === "BLOCKED_FAIL_CLOSED";
  const label = isBlocked
    ? compact
      ? "BLOCKED (exit 2)"
      : "BLOCKED (exit 2)"
    : "ALLOWED";

  return (
    <span
      className={`inline-flex items-center font-mono text-xs px-3 py-1 rounded-full border font-bold tracking-wider uppercase whitespace-nowrap shrink-0 ${
        isBlocked
          ? "border-red-300 bg-red-50 text-red-700"
          : "border-green-300 bg-green-50 text-green-800"
      }`}
    >
      {label}
    </span>
  );
}
