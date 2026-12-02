import type { ExecutionReceipt } from "../lib/birkin-engine";

interface StatusBadgeProps {
  decision: ExecutionReceipt["decision"];
}

export function StatusBadge({ decision }: StatusBadgeProps) {
  const isBlocked = decision === "BLOCKED_FAIL_CLOSED";
  const label = isBlocked ? "BLOCKED (exit 2)" : "ALLOWED";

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
