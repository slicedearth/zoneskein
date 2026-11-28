import {
  forceCenter,
  forceCollide,
  forceLink,
  forceManyBody,
  forceRadial,
  forceSimulation,
  type SimulationLinkDatum,
  type SimulationNodeDatum,
} from 'd3-force';
import type { EvidenceBundle, EvidenceNode } from './types';
export interface LayoutNode extends SimulationNodeDatum {
  readonly evidence: EvidenceNode;
  readonly id: string;
  readonly orbitRadius: number;
}

export interface LayoutLink extends SimulationLinkDatum<LayoutNode> {
  readonly label: string;
}

export const WIDTH = 1_100;
export const HEIGHT = 700;

export function nodeRadius(node: EvidenceNode): number {
  if (node.kind === 'subject') return 24;
  if (node.kind === 'resolver') return 19;
  if (node.kind === 'uncertainty') return 18;
  return 15;
}

export function layout(bundle: EvidenceBundle): {
  readonly links: readonly LayoutLink[];
  readonly nodes: readonly LayoutNode[];
} {
  let recordIndex = 0;
  const orbitAssignments = bundle.nodes.map((evidence) => {
    if (evidence.kind === 'subject') return 0;
    if (evidence.kind === 'resolver') return 90;
    if (evidence.kind === 'record' || evidence.kind === 'authority') {
      const orbit = recordIndex % 2 === 0 ? 185 : 265;
      recordIndex += 1;
      return orbit;
    }
    return 305;
  });
  const orbitCounts = new Map<number, number>();
  for (const orbit of orbitAssignments)
    orbitCounts.set(orbit, (orbitCounts.get(orbit) ?? 0) + 1);
  const orbitIndices = new Map<number, number>();
  const nodes: LayoutNode[] = bundle.nodes.map((evidence, index) => {
    const orbitRadius = orbitAssignments[index] ?? 0;
    const orbitIndex = orbitIndices.get(orbitRadius) ?? 0;
    const orbitCount = orbitCounts.get(orbitRadius) ?? 1;
    orbitIndices.set(orbitRadius, orbitIndex + 1);
    const phase = orbitRadius === 265 || orbitRadius === 305 ? Math.PI / orbitCount : 0;
    const angle = (orbitIndex / orbitCount) * Math.PI * 2 - Math.PI / 2 + phase;
    return {
      evidence,
      id: evidence.id,
      orbitRadius,
      x: WIDTH / 2 + Math.cos(angle) * orbitRadius,
      y: HEIGHT / 2 + Math.sin(angle) * orbitRadius,
    };
  });
  const links: LayoutLink[] = bundle.links.map((link) => ({
    label: link.label,
    source: link.source,
    target: link.target,
  }));
  const simulation = forceSimulation(nodes)
    .randomSource(() => 0.5)
    .force(
      'link',
      forceLink<LayoutNode, LayoutLink>(links)
        .id((node) => node.id)
        .distance((link) =>
          link.label === 'answer' || link.label === 'authority' || link.label === 'additional'
            ? 245
            : 140,
        )
        .strength(0.2),
    )
    .force('charge', forceManyBody().strength(-280).distanceMax(360))
    .force(
      'collide',
      forceCollide<LayoutNode>()
        .radius((node) => nodeRadius(node.evidence) + 29)
        .strength(0.92),
    )
    .force(
      'orbit',
      forceRadial<LayoutNode>((node) => node.orbitRadius, WIDTH / 2, HEIGHT / 2).strength(
        (node) => (node.evidence.kind === 'subject' ? 1 : 0.94),
      ),
    )
    .force('centre', forceCenter(WIDTH / 2, HEIGHT / 2))
    .stop();
  for (let tick = 0; tick < 320; tick += 1) simulation.tick();
  for (const node of nodes) {
    const radius = nodeRadius(node.evidence);
    node.x = Math.max(radius + 12, Math.min(WIDTH - radius - 12, node.x ?? WIDTH / 2));
    node.y = Math.max(radius + 12, Math.min(HEIGHT - radius - 12, node.y ?? HEIGHT / 2));
  }
  return { links, nodes };
}
