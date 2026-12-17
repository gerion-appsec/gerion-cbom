// SPDX-FileCopyrightText: 2026 Elihú Salcedo
// SPDX-License-Identifier: AGPL-3.0-or-later

// Graph view: the CBOM's dependency graph drawn with Cytoscape.js. Nodes are
// coloured by verdict with the theme's severity tokens and shaped by asset
// type; edges are `provides`, `dependsOn` and the material links. The layout is
// fcose (force-directed, with packed components) or concentric rings by type.
// Labels are drawn on the canvas as text. The toolbar, the zoom buttons, the
// keyboard handler and the list twin give every action without a pointer.
import cytoscape from 'cytoscape';
import fcose from 'cytoscape-fcose';

import { canDraw } from '../charts.ts';
import { cssVars, el } from '../dom.ts';
import type { GraphModel, GraphNode, NodeKind, NodeRole } from '../graph.ts';
import { APPLICATION_ID, buildGraph, NODE_KINDS, nodeOrder, shortLabel } from '../graph.ts';
import { verdictLabel } from '../policy.ts';
import { kindLabel } from '../table.ts';
import type { ThemeColors } from '../theme.ts';
import { relativeLuminance, themeColors } from '../theme.ts';
import { filterSearch, filterToggle, formatNumber, kindChip, pageHeader, segmented, typeClass, verdictBadge } from './components.ts';
import { icon, shapeGlyph, typeIconSvg } from './icons.ts';
import type { ViewContext } from './views.ts';

export type GraphLayout = 'force' | 'rings';

/** What the graph keeps between renders of the same CBOM (theme switch, view switch). */
export interface GraphState {
  layout: GraphLayout;
  hiddenKinds: Set<NodeKind>;
  hiddenRoles: Set<NodeRole>;
  allApplicationEdges: boolean;
  search: string;
  selected: string | null;
  positions: Map<string, { x: number; y: number }> | null;
  viewport: { zoom: number; pan: { x: number; y: number } } | null;
}

export function newGraphState(): GraphState {
  return { layout: 'force', hiddenKinds: new Set(), hiddenRoles: new Set(), allApplicationEdges: false, search: '', selected: null, positions: null, viewport: null };
}

const SHAPES: Record<NodeKind, cytoscape.Css.NodeShape> = {
  application: 'round-rectangle',
  library: 'round-hexagon',
  algorithm: 'ellipse',
  'related-crypto-material': 'round-diamond',
  certificate: 'round-tag',
  protocol: 'round-triangle',
  other: 'rectangle',
};

const RING: Record<NodeKind, number> = { application: 5, library: 4, protocol: 3, algorithm: 2, certificate: 1, 'related-crypto-material': 1, other: 0 };

/** Legend and filter entries for the fill colours, worst first, with the labels the Assets view uses. */
const ROLES: [NodeRole, string, string][] = [
  ['weak', 'broken today', 'var(--color-severity-critical)'],
  ['vulnerable', 'quantum-vulnerable', 'var(--color-severity-high)'],
  ['unknown', 'unknown', 'var(--color-severity-info)'],
  ['safe', 'quantum-safe', 'var(--color-gerion-savings)'],
  ['neutral', 'not applicable', 'var(--chart-neutral)'],
  ['unassessed', 'not assessed', 'var(--color-card)'],
];

function roleColor(c: ThemeColors, role: NodeRole): string {
  return { vulnerable: c.high, weak: c.critical, unknown: c.info, safe: c.safe, neutral: c.neutral, unassessed: c.surface }[role];
}

/** The type icon drawn inside a node, light or dark against the fill; in the type colour when hollow. */
const iconCache = new Map<string, string>();
function nodeIcon(kind: NodeKind, fill: string, typeColor: string, hollow: boolean): string {
  const ink = hollow ? typeColor : relativeLuminance(fill) > 0.4 ? '#1E1E1E' : '#FFFFFF';
  const key = `${kind}\u0000${ink}`;
  let uri = iconCache.get(key);
  if (!uri) {
    uri = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(typeIconSvg(kind, ink))}`;
    iconCache.set(key, uri);
  }
  return uri;
}

function nodeSize(node: GraphNode): number {
  if (node.kind === 'application') return 54;
  if (node.kind === 'library') return 40;
  return Math.round(Math.min(22 + 7 * Math.log10(1 + node.occurrences), 44));
}

function stylesheet(c: ThemeColors): cytoscape.StylesheetJson {
  return [
    {
      selector: 'node',
      style: {
        shape: 'data(shape)' as unknown as cytoscape.Css.NodeShape,
        width: 'data(size)',
        height: 'data(size)',
        'background-color': 'data(color)',
        'background-image': 'data(icon)',
        'background-width': '56%',
        'background-height': '56%',
        'background-clip': 'none',
        'border-width': 3,
        'border-color': 'data(typeColor)',
        label: 'data(label)',
        'font-family': 'Inter, ui-sans-serif, system-ui, sans-serif',
        'font-size': 11,
        'font-weight': 500,
        color: c.text,
        'text-valign': 'bottom',
        'text-halign': 'center',
        'text-margin-y': 4,
        'text-background-color': c.page,
        'text-background-opacity': 0.82,
        'text-background-padding': '2px',
        'text-background-shape': 'roundrectangle',
        'min-zoomed-font-size': 7,
        'overlay-opacity': 0,
      },
    },
    { selector: 'node.kind-application', style: { width: 84, height: 40, 'background-color': c.brand, 'background-image': 'none', 'border-color': c.brand, 'font-size': 13, 'font-weight': 600, 'text-valign': 'center', color: '#FFFFFF', 'text-background-opacity': 0, 'text-max-width': '80px', 'text-wrap': 'ellipsis' } },
    {
      selector: 'edge',
      style: {
        width: 1.25,
        'line-color': c.axis,
        'target-arrow-color': c.axis,
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.7,
        'curve-style': 'straight',
        opacity: 0.9,
      },
    },
    { selector: 'edge.provides', style: { 'line-color': c.series, 'target-arrow-color': c.series, opacity: 0.55, width: 1.5 } },
    { selector: 'edge.link', style: { 'line-style': 'dashed', 'line-dash-pattern': [5, 3] } },
    { selector: 'edge.app', style: { 'line-style': 'dotted', opacity: 0.6 } },
    { selector: 'edge.redundant', style: { display: 'none' } },
    { selector: 'edge.redundant.shown', style: { display: 'element', opacity: 0.25 } },
    { selector: '.hidden', style: { display: 'none' } },
    { selector: '.faded', style: { opacity: 0.12, 'text-opacity': 0.15 } },
    { selector: 'node.match', style: { 'underlay-color': c.brand, 'underlay-opacity': 0.2, 'underlay-padding': 6 } },
    { selector: 'node:selected', style: { 'underlay-color': c.brand, 'underlay-opacity': 0.4, 'underlay-padding': 8, 'border-width': 4 } },
    { selector: 'edge.near', style: { 'line-color': c.brand, 'target-arrow-color': c.brand, width: 2.5, opacity: 1 } },
    { selector: 'node.focused', style: { 'overlay-color': c.brand, 'overlay-opacity': 0.18, 'overlay-padding': 6 } },
  ];
}

let registered = false;
let live: cytoscape.Core | null = null;

export function destroyGraph(): void {
  live?.destroy();
  live = null;
}

/** The elements Cytoscape draws, with opaque ids: bom-refs never reach a selector. */
function elements(model: GraphModel, c: ThemeColors): { items: cytoscape.ElementDefinition[]; refOf: Map<string, string>; idOf: Map<string, string> } {
  const idOf = new Map<string, string>();
  const refOf = new Map<string, string>();
  const items: cytoscape.ElementDefinition[] = [];
  model.nodes.forEach((node, index) => {
    const id = `n${index}`;
    idOf.set(node.id, id);
    refOf.set(id, node.id);
    items.push({
      group: 'nodes',
      data: {
        id,
        label: shortLabel(node.name),
        shape: SHAPES[node.kind],
        size: nodeSize(node),
        color: node.kind === 'application' ? c.brand : roleColor(c, node.role),
        typeColor: c.types[node.kind] ?? c.types.other,
        icon: nodeIcon(node.kind, roleColor(c, node.role), c.types[node.kind] ?? c.types.other, node.role === 'unassessed'),
        ring: RING[node.kind],
      },
      classes: `kind-${node.kind} role-${node.role}`,
    });
  });
  model.edges.forEach((edge, index) => {
    const classes = [
      edge.kinds.includes('provides') ? 'provides' : '',
      edge.kinds.some((kind) => kind !== 'provides' && kind !== 'dependsOn' && kind !== 'contains') ? 'link' : '',
      edge.fromApplication ? 'app' : '',
      edge.redundant ? 'redundant' : '',
    ].filter(Boolean);
    items.push({ group: 'edges', data: { id: `e${index}`, source: idOf.get(edge.source)!, target: idOf.get(edge.target)! }, classes: classes.join(' ') });
  });
  return { items, refOf, idOf };
}

/**
 * Stretch a fresh layout along its short side so it has the canvas's aspect
 * ratio: fCoSE packs the graph into a roughly square cloud, which a wide canvas
 * would show small, with empty bands either side. At most 2.5 times.
 */
function fillCanvas(cy: cytoscape.Core): void {
  const box = cy.elements(':visible').boundingBox({ includeLabels: false });
  const width = cy.width();
  const height = cy.height();
  if (!box.w || !box.h || !width || !height) return;
  const ratio = width / height / (box.w / box.h);
  const sx = ratio > 1 ? Math.min(ratio, 2.5) : 1;
  const sy = ratio < 1 ? Math.min(1 / ratio, 2.5) : 1;
  if (sx === 1 && sy === 1) return;
  const cx = box.x1 + box.w / 2;
  const cyMid = box.y1 + box.h / 2;
  cy.nodes().positions((node) => {
    const { x, y } = node.position();
    return { x: cx + (x - cx) * sx, y: cyMid + (y - cyMid) * sy };
  });
}

function layoutOptions(state: GraphState): cytoscape.LayoutOptions {
  if (state.positions) {
    const positions = state.positions;
    return { name: 'preset', positions: (node: cytoscape.NodeSingular) => positions.get(node.id()) ?? { x: 0, y: 0 }, fit: !state.viewport, padding: 30 } as cytoscape.LayoutOptions;
  }
  if (state.layout === 'rings') {
    return {
      name: 'concentric',
      concentric: (node: cytoscape.NodeSingular) => Number(node.data('ring')),
      levelWidth: () => 1,
      minNodeSpacing: 18,
      startAngle: (3 / 2) * Math.PI,
      avoidOverlap: true,
      nodeDimensionsIncludeLabels: true,
      padding: 30,
      animate: false,
    } as cytoscape.LayoutOptions;
  }
  return {
    name: 'fcose',
    quality: 'default',
    randomize: true,
    animate: false,
    nodeDimensionsIncludeLabels: true,
    idealEdgeLength: 70,
    nodeRepulsion: 9000,
    nodeSeparation: 70,
    gravity: 0.3,
    packComponents: true,
    padding: 30,
  } as cytoscape.LayoutOptions;
}

export function renderGraphView(context: ViewContext, state: GraphState): HTMLElement {
  const { doc, open } = context;
  const model = buildGraph(open.cbom, open.verdicts);
  const byRef = new Map(model.nodes.map((node) => [node.id, node]));
  const ordered = nodeOrder(model.nodes);
  const kindsPresent = NODE_KINDS.filter((kind) => model.nodes.some((node) => node.kind === kind));
  const rolesPresent = ROLES.filter(([role]) => model.nodes.some((node) => node.role === role && node.kind !== 'application'));
  const visibleEdges = model.edges.filter((edge) => !edge.redundant).length;

  const canvas = el(doc, 'div', {
    class: 'graph-canvas',
    tabindex: 0,
    role: 'application',
    'aria-roledescription': 'graph',
    'aria-label': `Dependency graph of ${model.nodes.length} nodes. Arrow keys move between nodes, Enter opens one, plus and minus zoom, 0 fits, Escape clears.`,
  });
  const announce = el(doc, 'p', { class: 'visually-hidden', 'aria-live': 'polite' });
  const listSlot = el(doc, 'div', { class: 'chart-table graph-list max-h-96', hidden: true });
  const listToggle = el(doc, 'button', { type: 'button', class: 'chart-table-toggle', 'aria-expanded': 'false' }, 'View as list');

  let cy: cytoscape.Core | null = null;
  let refOf = new Map<string, string>();
  let idOf = new Map<string, string>();
  let focusIndex = -1;

  let framing = false;
  /** Fit the visible graph to the canvas, with a small margin; forget the user's viewport. */
  const frame = () => {
    if (!cy) return;
    framing = true;
    cy.fit(cy.elements(':visible'), 24);
    framing = false;
    state.viewport = null;
  };

  const nodeVisible = (node: GraphNode) => node.kind === 'application' || (!state.hiddenKinds.has(node.kind) && !state.hiddenRoles.has(node.role));
  const describe = (node: GraphNode) => `${node.name}, ${node.kind === 'application' ? 'application' : kindLabel(node.kind)}${node.result ? `, ${verdictLabel(node.result)}` : ''}, ${node.degree} connections`;

  /** Legend: what the shapes, icons, fills and lines mean, with the counts in this graph. */
  const legend = () => {
    const kinds = el(doc, 'ul', { class: 'space-y-1.5' });
    for (const kind of kindsPresent) {
      const count = model.nodes.filter((node) => node.kind === kind).length;
      kinds.appendChild(el(doc, 'li', { class: 'flex items-center gap-2 text-sm' },
        shapeGlyph(doc, kind, `legend-shape type-icon ${typeClass(kind)} h-4 w-4`),
        kind === 'application' ? el(doc, 'span', { class: 'badge badge-sm type-chip type-application' }, 'application') : kindChip(doc, kind),
        el(doc, 'span', { class: 'ml-auto figure text-xs text-muted' }, formatNumber(count))));
    }
    const fills = el(doc, 'ul', { class: 'space-y-1.5' });
    for (const [role, label, color] of rolesPresent) {
      const count = model.nodes.filter((node) => node.role === role && node.kind !== 'application').length;
      const swatch = cssVars(el(doc, 'span', { class: role === 'unassessed' ? 'legend-fill is-hollow' : 'legend-fill' }), { '--seg': color });
      fills.appendChild(el(doc, 'li', { class: 'flex items-center gap-2 text-sm' }, swatch, label, el(doc, 'span', { class: 'ml-auto figure text-xs text-muted' }, formatNumber(count))));
    }
    const lines = el(doc, 'ul', { class: 'space-y-1.5 text-sm' },
      ...([['solid', 'var(--chart-series)', 'Library provides the algorithm'], ['solid', 'var(--chart-axis)', 'Depends on'], ['dashed', 'var(--chart-axis)', 'Key or certificate → its algorithm'], ['dotted', 'var(--chart-axis)', 'Used directly by the application']] as const).map(([style, color, label]) =>
        el(doc, 'li', { class: 'flex items-center gap-2' }, cssVars(el(doc, 'span', { class: `legend-line is-${style}` }), { '--seg': color }), label)));
    const group = (title: string, ...children: HTMLElement[]) => el(doc, 'div', {}, el(doc, 'p', { class: 'legend-group text-xs font-semibold uppercase tracking-wide text-muted mb-2' }, title), ...children);
    return el(doc, 'aside', { class: 'glass-card p-5 space-y-5 graph-legend xl:sticky xl:top-32', 'aria-label': 'Legend' },
      el(doc, 'div', {}, el(doc, 'h2', { class: 'section-title' }, 'Legend'),
        el(doc, 'p', { class: 'text-xs text-muted mt-1' }, `${formatNumber(model.nodes.length)} nodes · ${formatNumber(visibleEdges)} edges. Click a node for its detail; its neighbours stay highlighted.`)),
      group('Shape, icon and outline: asset type', kinds),
      group('Fill: what it needs', fills, el(doc, 'p', { class: 'text-xs text-muted mt-2' }, 'The policy verdict. Hollow: the policy does not judge the type.')),
      group('Lines', lines),
      el(doc, 'p', { class: 'text-xs text-muted' }, 'Size grows with the number of uses in the source.'));
  };

  const highlight = () => {
    if (!cy) return;
    cy.batch(() => {
      cy!.elements().removeClass('faded near');
      cy!.nodes().unselect();
      const id = state.selected ? idOf.get(state.selected) : undefined;
      if (!id) return;
      const node = cy!.getElementById(id);
      node.select();
      const hood = node.closedNeighborhood();
      cy!.elements().not(hood).addClass('faded');
      node.connectedEdges().addClass('near');
    });
  };

  /** The assets the dialog's previous/next walk: the visible nodes, in keyboard order. */
  const sequence = () => ordered.filter((node) => node.kind !== 'application' && nodeVisible(node)).map((node) => node.id);

  const selectNode = (ref: string | null, center = false) => {
    state.selected = ref;
    highlight();
    syncList();
    const node = ref ? byRef.get(ref) : undefined;
    if (node) announce.textContent = `Selected ${describe(node)}.`;
    if (cy && ref && center) {
      const target = cy.getElementById(idOf.get(ref) ?? '');
      if (target.nonempty()) cy.animate({ center: { eles: target }, zoom: Math.max(cy.zoom(), 1) }, { duration: 200 });
    }
  };

  /** Select a node and open its asset in the shared detail dialog. */
  const openNode = (ref: string | null, center = false) => {
    selectNode(ref, center);
    if (ref && ref !== APPLICATION_ID && open.cbom.byId.has(ref)) context.select(ref, sequence());
  };
  context.onSelect((ref) => {
    if (ref && ref !== state.selected && byRef.has(ref)) selectNode(ref, true);
  });

  const applyFilters = () => {
    if (!cy) return;
    cy.batch(() => {
      for (const node of model.nodes) cy!.getElementById(idOf.get(node.id)!).toggleClass('hidden', !nodeVisible(node));
      cy!.edges('.redundant').toggleClass('shown', state.allApplicationEdges);
      const needle = state.search.trim().toLowerCase();
      cy!.nodes().removeClass('match');
      if (needle) for (const node of model.nodes) if (node.name.toLowerCase().includes(needle)) cy!.getElementById(idOf.get(node.id)!).addClass('match');
    });
  };

  const focusStep = (step: number) => {
    const visible = ordered.filter(nodeVisible);
    if (!visible.length || !cy) return;
    const current = focusIndex >= 0 ? visible.findIndex((node) => node.id === ordered[focusIndex]?.id) : -1;
    const next = visible[(current + step + visible.length) % visible.length];
    focusIndex = ordered.indexOf(next);
    cy.nodes().removeClass('focused');
    const target = cy.getElementById(idOf.get(next.id)!);
    target.addClass('focused');
    const position = target.renderedPosition();
    const box = canvas.getBoundingClientRect();
    if (position.x < 40 || position.y < 40 || position.x > box.width - 40 || position.y > box.height - 40) cy.center(target);
    announce.textContent = describe(next);
  };

  const zoomBy = (factor: number) => {
    if (!cy) return;
    cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: canvas.clientWidth / 2, y: canvas.clientHeight / 2 } });
  };

  canvas.addEventListener('keydown', (event) => {
    const key = event.key;
    if (key === 'ArrowRight' || key === 'ArrowDown') focusStep(1);
    else if (key === 'ArrowLeft' || key === 'ArrowUp') focusStep(-1);
    else if (key === 'Home') { focusIndex = -1; focusStep(1); }
    else if ((key === 'Enter' || key === ' ') && focusIndex >= 0) openNode(ordered[focusIndex].id);
    else if (key === '+' || key === '=') zoomBy(1.25);
    else if (key === '-' || key === '_') zoomBy(0.8);
    else if (key === '0') frame();
    else if (key === 'Escape') selectNode(null);
    else return;
    event.preventDefault();
  });

  const tool = (iconName: 'zoom-in' | 'zoom-out' | 'fit' | 'refresh', label: string, action: () => void) => {
    const button = el(doc, 'button', { type: 'button', class: 'btn btn-sm btn-square', title: label, 'aria-label': label }, icon(doc, iconName, 'h-4 w-4'));
    button.addEventListener('click', action);
    return button;
  };
  const relayout = () => {
    state.positions = null;
    state.viewport = null;
    mount();
  };
  const tools = el(doc, 'div', { class: 'graph-tools' },
    tool('zoom-in', 'Zoom in', () => zoomBy(1.25)),
    tool('zoom-out', 'Zoom out', () => zoomBy(0.8)),
    tool('fit', 'Fit the graph', () => frame()),
    tool('refresh', 'Lay out again', relayout));

  // The list twin: every node, with its verdict and a button that selects it.
  const listRows = new Map<string, HTMLTableRowElement>();
  const listTable = el(doc, 'table', {},
    el(doc, 'thead', {}, el(doc, 'tr', {}, el(doc, 'th', { scope: 'col' }, 'Node'), el(doc, 'th', { scope: 'col' }, 'Type'), el(doc, 'th', { scope: 'col' }, 'Verdict'), el(doc, 'th', { scope: 'col' }, 'Connections'))),
    el(doc, 'tbody', {}, ...ordered.map((node) => {
      const button = el(doc, 'button', { type: 'button', class: 'text-link text-left' }, node.name);
      button.addEventListener('click', () => openNode(node.id, true));
      const row = el(doc, 'tr', {}, el(doc, 'td', {}, button), el(doc, 'td', {}, node.kind === 'application' ? 'application' : kindChip(doc, node.kind)), el(doc, 'td', {}, node.result ? verdictBadge(doc, node.result) : ''), el(doc, 'td', {}, node.degree));
      listRows.set(node.id, row);
      return row;
    })));
  listSlot.appendChild(listTable);
  const syncList = () => {
    for (const [ref, row] of listRows) {
      const node = byRef.get(ref)!;
      row.hidden = !nodeVisible(node);
      row.setAttribute('aria-selected', String(ref === state.selected));
    }
  };
  const setList = (openList: boolean) => {
    if (openList) listSlot.removeAttribute('hidden');
    else listSlot.setAttribute('hidden', '');
    listToggle.setAttribute('aria-expanded', String(openList));
    listToggle.textContent = openList ? 'Hide list' : 'View as list';
  };
  listToggle.addEventListener('click', () => setList(listSlot.hasAttribute('hidden')));

  const filters = el(doc, 'div', { class: 'filter-bar', role: 'search', 'aria-label': 'Filter the graph' },
    filterSearch(doc, state.search, 'Find a node…', 'Find a node', (value) => {
      state.search = value;
      applyFilters();
    }));
  const searchInput = filters.querySelector('input')!;
  searchInput.addEventListener('keydown', (event) => {
    if (event.key !== 'Enter') return;
    const needle = state.search.trim().toLowerCase();
    const found = ordered.find((node) => nodeVisible(node) && node.name.toLowerCase().includes(needle));
    if (needle && found) openNode(found.id, true);
  });
  for (const kind of kindsPresent.filter((kind) => kind !== 'application')) {
    const count = model.nodes.filter((node) => node.kind === kind).length;
    filters.appendChild(filterToggle(doc, `${kindLabel(kind)} ${count}`, !state.hiddenKinds.has(kind), (checked) => {
      if (checked) state.hiddenKinds.delete(kind);
      else state.hiddenKinds.add(kind);
      applyFilters();
      syncList();
    }, { kind }));
  }
  const roleFilters = el(doc, 'div', { class: 'filter-bar pt-0', role: 'group', 'aria-label': 'Verdicts' });
  for (const [role, label, color] of rolesPresent) {
    const count = model.nodes.filter((node) => node.role === role && node.kind !== 'application').length;
    roleFilters.appendChild(filterToggle(doc, `${label} ${count}`, !state.hiddenRoles.has(role), (checked) => {
      if (checked) state.hiddenRoles.delete(role);
      else state.hiddenRoles.add(role);
      applyFilters();
      syncList();
    }, { dot: role === 'unassessed' ? 'var(--color-border-secondary)' : color }));
  }
  const appEdges = filterToggle(doc, 'All application edges', state.allApplicationEdges, (checked) => {
    state.allApplicationEdges = checked;
    applyFilters();
  });
  roleFilters.appendChild(el(doc, 'div', { class: 'filter-end' },
    appEdges,
    segmented(doc, 'Layout', [['force', 'Force'], ['rings', 'Rings']], state.layout, (layout) => {
      state.layout = layout;
      relayout();
    })));

  const mount = () => {
    destroyGraph();
    if (!canDraw(doc.createElement('canvas'))) {
      // No canvas (tests, very old browsers): the list twin is the graph.
      setList(true);
      canvas.appendChild(el(doc, 'p', { class: 'p-6 text-sm text-muted' }, 'This browser cannot draw the graph; the list below shows every node.'));
      return;
    }
    if (!registered) {
      cytoscape.use(fcose);
      registered = true;
    }
    const c = themeColors(doc);
    const built = elements(model, c);
    refOf = built.refOf;
    idOf = built.idOf;
    const started = performance.now();
    cy = cytoscape({
      container: canvas,
      elements: built.items,
      style: stylesheet(c),
      layout: { name: 'null' } as cytoscape.LayoutOptions,
      minZoom: 0.1,
      maxZoom: 4,
      boxSelectionEnabled: false,
      selectionType: 'single',
      autoungrabify: false,
    });
    live = cy;
    applyFilters();
    const fresh = !state.positions;
    const layoutElements = cy.elements().not('.redundant');
    layoutElements.layout(layoutOptions(state)).run();
    if (fresh) fillCanvas(cy);
    if (state.viewport) cy.viewport(state.viewport);
    else frame();
    canvas.setAttribute('data-nodes', String(cy.nodes(':visible').length));
    canvas.setAttribute('data-edges', String(cy.edges(':visible').length));
    canvas.setAttribute('data-layout-ms', String(Math.round(performance.now() - started)));
    const positions = new Map<string, { x: number; y: number }>();
    cy.nodes().forEach((node) => void positions.set(node.id(), { ...node.position() }));
    state.positions = positions;
    cy.on('dragfree', 'node', (event) => void state.positions?.set(event.target.id(), { ...event.target.position() }));
    // A pan or zoom by the user is kept; until then the graph refits when the canvas resizes.
    cy.on('viewport', () => {
      if (cy && !framing) state.viewport = { zoom: cy.zoom(), pan: { ...cy.pan() } };
    });
    cy.on('resize', () => {
      if (!state.viewport) frame();
    });
    cy.on('tap', 'node', (event) => {
      const ref = refOf.get(event.target.id());
      if (ref) {
        focusIndex = ordered.findIndex((node) => node.id === ref);
        openNode(ref);
      }
    });
    cy.on('tap', (event) => {
      if (event.target === cy) selectNode(null);
    });
    highlight();
  };
  context.afterMount(mount);

  syncList();

  const headerNote = 'Drag to pan, scroll to zoom, click a node to open it; arrow keys move between nodes.';
  return el(doc, 'section', { 'aria-label': 'Dependency graph' },
    pageHeader(doc, el(doc, 'h1', { class: 'text-3xl font-bold' }, 'Graph'), open.title),
    el(doc, 'div', { class: 'glass-card mb-4' }, filters, roleFilters),
    el(doc, 'div', { class: 'grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_22rem] gap-6 items-start' },
      el(doc, 'div', { class: 'glass-card p-4 min-w-0' },
        el(doc, 'div', { class: 'relative' }, canvas, tools),
        el(doc, 'p', { class: 'text-xs text-muted mt-3' }, headerNote),
        el(doc, 'div', { class: 'mt-2' }, listToggle, listSlot),
        announce),
      legend()));
}
