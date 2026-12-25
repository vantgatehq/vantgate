// The audit log as OpenTelemetry logs in the OTLP/JSON encoding, so it can be sent to a collector
// (POST to /v1/logs) or loaded by any tool that reads OTLP. One log record per audit line.

import { oldWithoutSecrets } from './hidden.ts';

type AnyValue = { stringValue: string } | { intValue: string } | { doubleValue: number } | { boolValue: boolean } | { arrayValue: { values: AnyValue[] } };

function value(v: unknown): AnyValue {
  if (typeof v === 'string') return { stringValue: v };
  if (typeof v === 'boolean') return { boolValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v };
  if (Array.isArray(v)) return { arrayValue: { values: v.map(value) } };
  return { stringValue: JSON.stringify(v) };
}

// OTLP severity numbers: INFO 9, WARN 13, ERROR 17.
function severity(e: Record<string, unknown>): [number, string] {
  if (e.event === 'crash') return [17, 'ERROR'];
  if (e.decision === 'block' || e.decision === 'warn') return [13, 'WARN'];
  return [9, 'INFO'];
}

export function toOtlp(auditText: string, version: string) {
  const logRecords = auditText
    .split('\n')
    .filter((l) => l.trim())
    .map((line) => {
      let e: Record<string, unknown>;
      try {
        e = Object(JSON.parse(line)) as Record<string, unknown>;
      } catch {
        e = { event: 'unreadable', decision: 'warn' }; // a damaged line; `vantgate verify-log` says where
      }
      const ms = Date.parse(String(e.ts));
      const [severityNumber, severityText] = severity(e);
      return {
        timeUnixNano: (BigInt(Number.isNaN(ms) ? 0 : ms) * 1_000_000n).toString(),
        severityNumber,
        severityText,
        body: { stringValue: String(e.event) },
        attributes: Object.entries(e)
          .filter(([k]) => k !== 'ts' && k !== 'event')
          .map(([k, v]) => ({ key: `vantgate.${k}`, value: value(/^(server|program)$/.test(k) && typeof v === 'string' ? oldWithoutSecrets(v) : v) })),
      };
    });
  return {
    resourceLogs: [
      {
        resource: { attributes: [{ key: 'service.name', value: { stringValue: 'vantgate' } }] },
        scopeLogs: [{ scope: { name: 'vantgate', version }, logRecords }],
      },
    ],
  };
}
