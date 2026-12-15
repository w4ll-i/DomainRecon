import { useEffect, useMemo, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import cytoscape from 'cytoscape';
import type { Core, ElementDefinition } from 'cytoscape';
import styles from './SurfaceGraph.module.css';

export interface GraphNode {
  id: string;
  kind: string;
  label?: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation?: string;
}

export interface SurfaceGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  height?: number;
}

const KIND_COLORS: Record<string, string> = {
  domain: '#2c7bb6',
  subdomain: '#abd9e9',
  ip: '#fdae61',
  asn: '#d73027',
  cname_target: '#f46d43',
  tls_endpoint: '#1a9850',
};

const DEFAULT_COLOR = '#888888';

function colorForKind(kind: string): string {
  return KIND_COLORS[kind] ?? DEFAULT_COLOR;
}

export function SurfaceGraph(props: SurfaceGraphProps) {
  const { nodes, edges, height = 400 } = props;
  const { t } = useTranslation();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);

  const presentKinds = useMemo(() => {
    const seen = new Set<string>();
    for (const node of nodes) {
      seen.add(node.kind);
    }
    return Array.from(seen);
  }, [nodes]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) {
      return;
    }
    if (!nodes || nodes.length === 0) {
      return;
    }

    const nodeIds = new Set<string>();
    for (const node of nodes) {
      nodeIds.add(node.id);
    }

    const elements: ElementDefinition[] = [];
    for (const node of nodes) {
      elements.push({
        data: {
          id: node.id,
          kind: node.kind,
          label: node.label ?? node.id,
          tooltip: `${node.kind}:${node.id}`,
          color: colorForKind(node.kind),
        },
      });
    }
    for (let i = 0; i < edges.length; i += 1) {
      const edge = edges[i];
      if (!nodeIds.has(edge.source) || !nodeIds.has(edge.target)) {
        continue;
      }
      elements.push({
        data: {
          id: `e-${i}-${edge.source}-${edge.target}`,
          source: edge.source,
          target: edge.target,
          relation: edge.relation ?? '',
        },
      });
    }

    let cy: Core | null = null;
    try {
      cy = cytoscape({
        container,
        elements,
        layout: { name: 'cose', animate: false, fit: true, padding: 24 },
        style: [
          {
            selector: 'node',
            style: {
              'background-color': 'data(color)',
              label: 'data(label)',
              color: '#1f2933',
              'font-size': 10,
              'text-valign': 'bottom',
              'text-halign': 'center',
              'text-margin-y': 4,
              'text-background-color': '#ffffff',
              'text-background-opacity': 0.8,
              'text-background-padding': '2px',
              'border-width': 1,
              'border-color': '#ffffff',
              width: 18,
              height: 18,
            },
          },
          {
            selector: 'edge',
            style: {
              width: 1,
              'line-color': '#c7ccd1',
              'target-arrow-color': '#c7ccd1',
              'target-arrow-shape': 'triangle',
              'curve-style': 'bezier',
              opacity: 0.7,
            },
          },
          {
            selector: 'node:selected',
            style: {
              'border-width': 2,
              'border-color': '#1f2933',
            },
          },
        ],
        wheelSensitivity: 0.2,
      });

      cy.nodes().forEach((n) => {
        const tooltip = n.data('tooltip');
        if (typeof tooltip === 'string') {
          const dom = (n as unknown as { popperRef?: () => unknown }).popperRef;
          if (!dom) {
            // Pas de popper disponible : laisser le libellé natif suffire.
          }
        }
      });

      // Infobulle native via l'attribut title du conteneur au survol d'un noeud.
      cy.on('mouseover', 'node', (evt) => {
        const tooltip = evt.target.data('tooltip');
        if (typeof tooltip === 'string') {
          container.setAttribute('title', tooltip);
        }
      });
      cy.on('mouseout', 'node', () => {
        container.removeAttribute('title');
      });

      cyRef.current = cy;
    } catch {
      cyRef.current = null;
    }

    return () => {
      try {
        if (cyRef.current) {
          cyRef.current.destroy();
        }
      } catch {
        // Teardown silencieux : si l'instance a déjà sauté, rien à faire.
      }
      cyRef.current = null;
      if (container) {
        container.removeAttribute('title');
      }
    };
  }, [nodes, edges]);

  const style = { height: `${height}px` };

  if (!nodes || nodes.length === 0) {
    return (
      <div className={styles.graph} style={style} aria-label={t('surfaceGraph.empty', 'Aucun nœud à afficher')}>
        <div className={styles.empty}>{t('surfaceGraph.empty', 'Aucun nœud à afficher')}</div>
      </div>
    );
  }

  return (
    <div className={styles.graph} style={style}>
      <div ref={containerRef} className={styles.canvas} role="img" aria-label={t('surfaceGraph.label', 'Graphe de surface')} />
      {presentKinds.length > 0 ? (
        <div className={styles.legend}>
          {presentKinds.map((kind) => (
            <span key={kind} className={styles.legendItem}>
              <span className={styles.swatch} style={{ background: colorForKind(kind) }} />
              {kind}
            </span>
          ))}
        </div>
      ) : null}
    </div>
  );
}
