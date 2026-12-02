import { Bug, FileCode, ShieldAlert, ShieldCheck } from "lucide-react";
import {
  formatVerificationMessage,
  type ExecutionReceipt,
} from "../lib/birkin-engine";

interface ReceiptPanelProps {
  activeReceipt: ExecutionReceipt;
  isTampered: boolean;
  verifyStatus: "IDLE" | "CHECKING" | "VALID" | "REJECTED";
  verifyReason: string;
  onOpenYaml: () => void;
  onToggleTamper: () => void;
  onVerify: () => void;
}

export function ReceiptPanel({
  activeReceipt,
  isTampered,
  verifyStatus,
  verifyReason,
  onOpenYaml,
  onToggleTamper,
  onVerify,
}: ReceiptPanelProps) {
  const isHmac = activeReceipt.signingScheme === "HMAC-SHA256-FALLBACK";
  const statusMessage = formatVerificationMessage(
    activeReceipt.signingScheme,
    verifyStatus,
    verifyReason
  );

  return (
    <div className="p-4 rounded-xl border border-slate-200/80 bg-[#f8fafc] space-y-3 font-mono text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="text-[#475467] uppercase text-[10px] tracking-wider font-semibold">
            Execution Receipt
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onOpenYaml}
            className="px-2.5 py-1.5 rounded-full border border-slate-300 text-[11px] font-mono text-[#111827] bg-white hover:bg-slate-50 transition-colors flex items-center gap-1 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            <FileCode className="w-3 h-3 text-[#475467]" />
            <span>Export CI YAML</span>
          </button>
          <button
            type="button"
            onClick={onToggleTamper}
            className={`px-2.5 py-1.5 rounded-full border text-[11px] font-mono transition-colors flex items-center gap-1 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
              isTampered
                ? "border-red-300 bg-red-50 text-red-700"
                : "border-slate-300 text-[#334155] bg-white hover:border-red-400 hover:text-red-700"
            }`}
            title="Mutate one byte in the payload to test tamper detection"
          >
            <Bug className="w-3 h-3" />
            <span>{isTampered ? "Restore original" : "Change one byte"}</span>
          </button>
          <button
            type="button"
            onClick={onVerify}
            className={`px-3 py-1.5 rounded-full border text-[11px] font-mono font-semibold transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
              verifyStatus === "VALID"
                ? "border-green-300 bg-green-50 text-green-800"
                : verifyStatus === "REJECTED"
                ? "border-red-300 bg-red-50 text-red-700"
                : "border-slate-300 bg-white text-[#111827] hover:bg-slate-50"
            }`}
          >
            {verifyStatus === "VALID"
              ? isHmac
                ? "✓ HMAC CHECK PASSED"
                : "✓ SIGNATURE CHECK PASSED"
              : verifyStatus === "REJECTED"
              ? "✗ TAMPER DETECTED"
              : "Check receipt"}
          </button>
        </div>
      </div>

      {isHmac && (
        <div
          role="note"
          className="p-2.5 rounded-xl border border-amber-300 bg-amber-50 text-amber-900 text-[11px] font-mono leading-relaxed"
        >
          Your browser lacks WebCrypto Ed25519; using an HMAC, which only this page can check.
        </div>
      )}

      {verifyStatus !== "IDLE" && (
        <div
          className={`p-2.5 rounded-xl border text-[11px] font-mono flex items-center justify-between ${
            verifyStatus === "VALID"
              ? "border-green-300 bg-green-50 text-green-800"
              : "border-red-300 bg-red-50 text-red-700"
          }`}
        >
          <div className="flex items-center gap-1.5">
            {verifyStatus === "VALID" ? (
              <ShieldCheck className="w-4 h-4 shrink-0" />
            ) : (
              <ShieldAlert className="w-4 h-4 shrink-0" />
            )}
            <span>
              {verifyStatus === "VALID"
                ? `✓ ${statusMessage}`
                : `✗ ${verifyReason}`}
            </span>
          </div>
        </div>
      )}

      {isTampered && (
        <p className="text-[11px] text-red-700 bg-red-50/70 border border-red-200 rounded-lg px-2.5 py-1.5">
          Changed field: <code>mcpRequest</code> first byte flipped from <code>{"{"}</code> to{" "}
          <code>[</code>, so the recomputed SHA-256 no longer matches the stored{" "}
          <code>payloadSha256</code>.
        </p>
      )}

      <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-200/80 text-[10px]">
        <span className="text-[#475467]">Payload SHA-256:</span>
        <span className="col-span-2 truncate text-[#1e293b] select-all font-mono">
          {activeReceipt.payloadSha256}
        </span>

        <span className="text-[#475467]">Prev Hash Link:</span>
        <span className="col-span-2 truncate text-[#475467] select-all font-mono">
          {activeReceipt.prevReceiptHash}
        </span>

        <span className="text-[#475467]">Merkle Root:</span>
        <span className="col-span-2 truncate text-[#334155] font-semibold select-all font-mono">
          {activeReceipt.merkleRoot}
        </span>

        <span className="text-[#475467]">{isHmac ? "HMAC tag:" : "Signature:"}</span>
        <span className="col-span-2 truncate text-green-800 font-semibold select-all font-mono">
          {activeReceipt.ed25519SignatureHex}
        </span>

        <span className="text-[#475467]">{isHmac ? "HMAC key fingerprint:" : "Public key:"}</span>
        <span className="col-span-2 truncate text-[#334155] select-all font-mono">
          {activeReceipt.publicKeyHex}
        </span>
      </div>
    </div>
  );
}
