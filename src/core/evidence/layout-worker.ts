import { layout } from './layout';
import { MAX_GRAPH_NODES, MAX_GRAPH_LINKS, type EvidenceBundle } from './types';
const scope = globalThis as unknown as {
  onmessage: (event: MessageEvent<EvidenceBundle | null>) => void;
  postMessage: (result: ReturnType<typeof layout>) => void;
};
scope.onmessage = (event) => {
  // Dedicated workers can receive browser-delivered messages with an empty origin.
  if (
    !event.isTrusted ||
    event.source !== null ||
    (event.origin !== '' && event.origin !== globalThis.location.origin)
  )
    return;
  const data = event.data;
  if (
    !Array.isArray(data?.nodes) ||
    !Array.isArray(data.links) ||
    data.nodes.length > MAX_GRAPH_NODES ||
    data.links.length > MAX_GRAPH_LINKS
  )
    throw new Error('Invalid graph size.');
  scope.postMessage(layout(data));
};
