import { parseReportPayload } from './parse-report';
import type { ParsedReport } from './report-groups';
import { extractMailReportPayloads } from './report-archive';

export interface MailArchiveRequest {
  readonly name: string;
  readonly source: Uint8Array;
  readonly expandedOctets: number;
}

export type MailArchiveResponse =
  | { readonly ok: true; readonly payloads: readonly ParsedReport[] }
  | { readonly ok: false; readonly error: string };

const scope = globalThis as unknown as {
  onmessage: ((event: MessageEvent<MailArchiveRequest | null>) => void) | null;
  postMessage(value: MailArchiveResponse, transfer: Transferable[]): void;
};

scope.onmessage = (event) => {
  // Only the creating context sends native messages to this dedicated worker.
  if (
    !event.isTrusted ||
    event.source !== null ||
    (event.origin !== '' && event.origin !== globalThis.location.origin)
  )
    return;
  void parseArchive(event.data);
};
async function parseArchive(data: MailArchiveRequest | null) {
  try {
    if (
      typeof data?.name !== 'string' ||
      data.name.length > 1024 ||
      !(data.source instanceof Uint8Array)
    )
      throw new Error('Invalid report input.');
    const payloads = extractMailReportPayloads(data.name, data.source, {
      expandedOctets: data.expandedOctets,
    });
    const parsed: ParsedReport[] = [];
    for (const payload of payloads) parsed.push(await parseReportPayload(data.name, payload));
    scope.postMessage({ ok: true, payloads: parsed }, []);
  } catch (cause) {
    scope.postMessage(
      {
        ok: false,
        error: cause instanceof Error ? cause.message : 'The archive could not be expanded.',
      },
      [],
    );
  }
}
