import React, { useRef, useEffect, useState, useMemo } from 'react';
import {
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Search,
  Activity,
  Layers,
} from 'lucide-react';
import { AnalysisEvent, NetworkSinkEntry, ProcessNode } from '../../types/telemetry';

export interface GraphNode {
  id: string;
  label: string;
  type: 'process' | 'network' | 'file' | 'registry' | 'memory';
  pid?: number;
  threatLevel: 'clean' | 'suspicious' | 'malicious';
  tactic?: string;
  x: number;
  y: number;
  vx: number;
  vy: number;
  radius: number;
}

export interface GraphEdge {
  source: string;
  target: string;
  label: string;
  type: 'spawn' | 'inject' | 'connect' | 'write' | 'read';
}

interface BehaviorGraphViewProps {
  tree?: ProcessNode[];
  events?: AnalysisEvent[];
  networkSinks?: NetworkSinkEntry[];
  selectedPid?: number | null;
  onSelectPid?: (pid: number | null) => void;
  sessionId?: string;
}

export const BehaviorGraphView: React.FC<BehaviorGraphViewProps> = ({
  tree = [],
  events = [],
  networkSinks = [],
  selectedPid,
  onSelectPid,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  // View state
  const [zoom, setZoom] = useState<number>(1.0);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [tacticFilter, setTacticFilter] = useState<string>('all');
  const [stressMode, setStressMode] = useState<boolean>(false);
  const [fps, setFps] = useState<number>(60);
  const [hoveredNode, setHoveredNode] = useState<GraphNode | null>(null);

  // Dragging state
  const isDraggingRef = useRef<boolean>(false);
  const dragStartRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
  const draggedNodeRef = useRef<GraphNode | null>(null);

  // Nodes & Edges extraction
  const { initialNodes, initialEdges } = useMemo(() => {
    const nodes: GraphNode[] = [];
    const edges: GraphEdge[] = [];
    const nodeMap = new Set<string>();

    const addNode = (n: GraphNode) => {
      if (!nodeMap.has(n.id)) {
        nodeMap.add(n.id);
        nodes.push(n);
      }
    };

    // 1. Walk Process Tree DAG
    const walkTree = (items: ProcessNode[], parentId?: string) => {
      for (const p of items) {
        const pId = `proc_${p.pid}`;
        const isMal = p.risk === 'malicious';
        const isSusp = p.risk === 'suspicious';

        addNode({
          id: pId,
          label: p.name || p.exe || `PID ${p.pid}`,
          type: 'process',
          pid: p.pid,
          threatLevel: isMal ? 'malicious' : isSusp ? 'suspicious' : 'clean',
          tactic: isMal ? 'Execution' : 'Discovery',
          x: (Math.random() - 0.5) * 400,
          y: (Math.random() - 0.5) * 400,
          vx: 0,
          vy: 0,
          radius: 18,
        });

        if (parentId) {
          edges.push({
            source: parentId,
            target: pId,
            label: 'spawn',
            type: 'spawn',
          });
        }

        if (p.children && p.children.length > 0) {
          walkTree(p.children, pId);
        }
      }
    };

    if (tree.length > 0) {
      walkTree(tree);
    } else {
      // Seed default baseline root process
      addNode({
        id: 'proc_1001',
        label: 'systemd (PID 1)',
        type: 'process',
        pid: 1,
        threatLevel: 'clean',
        tactic: 'Persistence',
        x: -50,
        y: -100,
        vx: 0,
        vy: 0,
        radius: 20,
      });
      addNode({
        id: 'proc_1042',
        label: 'malware.elf (PID 1042)',
        type: 'process',
        pid: 1042,
        threatLevel: 'malicious',
        tactic: 'Execution',
        x: 60,
        y: -20,
        vx: 0,
        vy: 0,
        radius: 22,
      });
      edges.push({
        source: 'proc_1001',
        target: 'proc_1042',
        label: 'spawn',
        type: 'spawn',
      });
    }

    // 2. Add Network Sink Nodes
    networkSinks.slice(0, 50).forEach((net, idx) => {
      const netId = `net_${net.id || idx}`;
      const isMal = Boolean(net.ids_alerts && net.ids_alerts.length > 0);
      addNode({
        id: netId,
        label: net.sni || net.request || `${net.type.toUpperCase()} #${idx}`,
        type: 'network',
        threatLevel: isMal ? 'malicious' : 'suspicious',
        tactic: 'C2',
        x: (Math.random() - 0.5) * 500,
        y: (Math.random() - 0.5) * 500,
        vx: 0,
        vy: 0,
        radius: 14,
      });

      const parentProcId = nodes.find((n) => n.type === 'process')?.id || 'proc_1042';
      edges.push({
        source: parentProcId,
        target: netId,
        label: 'connect',
        type: 'connect',
      });
    });

    // 3. Add Dropped Files & Registry from Events
    events.slice(0, 100).forEach((ev, idx) => {
      const targetStr =
        typeof ev.target === 'object'
          ? ev.target?.path || ev.target?.domain || ev.target?.addr || ev.target?.description || ''
          : String(ev.target || '');

      if (ev.category === 'file' && (ev.action === 'write' || ev.action === 'create')) {
        const fileId = `file_${idx}_${targetStr.slice(-15)}`;
        addNode({
          id: fileId,
          label: targetStr.split('/').pop() || targetStr || 'dropped_file.bin',
          type: 'file',
          threatLevel: ev.severity === 'malicious' ? 'malicious' : 'suspicious',
          tactic: 'Persistence',
          x: (Math.random() - 0.5) * 500,
          y: (Math.random() - 0.5) * 500,
          vx: 0,
          vy: 0,
          radius: 12,
        });

        const pId = ev.actor?.pid ? `proc_${ev.actor.pid}` : nodes.find((n) => n.type === 'process')?.id;
        if (pId && nodeMap.has(pId)) {
          edges.push({
            source: pId,
            target: fileId,
            label: 'write',
            type: 'write',
          });
        }
      } else if (ev.category === 'registry') {
        const regId = `reg_${idx}_${targetStr.slice(-15)}`;
        addNode({
          id: regId,
          label: targetStr.split('\\').pop() || targetStr || 'reg_key',
          type: 'registry',
          threatLevel: 'suspicious',
          tactic: 'Persistence',
          x: (Math.random() - 0.5) * 500,
          y: (Math.random() - 0.5) * 500,
          vx: 0,
          vy: 0,
          radius: 12,
        });
      }
    });

    // 4. Stress Mode Generation (5,000+ nodes benchmark)
    if (stressMode) {
      const rootId = nodes[0]?.id || 'proc_1042';
      for (let i = 0; i < 5000; i++) {
        const clusterIdx = Math.floor(i / 1000);
        const subId = `stress_node_${i}`;
        const type: GraphNode['type'] = i % 4 === 0 ? 'file' : i % 4 === 1 ? 'network' : i % 4 === 2 ? 'registry' : 'memory';
        const angle = (i % 360) * (Math.PI / 180);
        const dist = 300 + (i % 800);

        nodes.push({
          id: subId,
          label: `node_${i}`,
          type,
          threatLevel: i % 7 === 0 ? 'malicious' : i % 3 === 0 ? 'suspicious' : 'clean',
          tactic: clusterIdx === 0 ? 'Execution' : clusterIdx === 1 ? 'Persistence' : clusterIdx === 2 ? 'C2' : 'Exfiltration',
          x: Math.cos(angle) * dist,
          y: Math.sin(angle) * dist,
          vx: 0,
          vy: 0,
          radius: 6,
        });

        if (i % 2 === 0) {
          edges.push({
            source: rootId,
            target: subId,
            label: 'ref',
            type: 'read',
          });
        }
      }
    }

    return { initialNodes: nodes, initialEdges: edges };
  }, [tree, events, networkSinks, stressMode]);

  // Mutable physics simulation state
  const nodesRef = useRef<GraphNode[]>([]);
  const edgesRef = useRef<GraphEdge[]>([]);

  useEffect(() => {
    nodesRef.current = initialNodes.map((n) => ({ ...n }));
    edgesRef.current = [...initialEdges];
  }, [initialNodes, initialEdges]);

  // Main 60 FPS Physics Simulation & Canvas Rendering Loop
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId: number;
    let frameCount = 0;
    let lastFpsUpdate = performance.now();

    const render = (time: number) => {
      // FPS tracking
      frameCount++;
      if (time - lastFpsUpdate >= 1000) {
        setFps(Math.round((frameCount * 1000) / (time - lastFpsUpdate)));
        frameCount = 0;
        lastFpsUpdate = time;
      }

      const width = canvas.width;
      const height = canvas.height;

      // Physics Step (Forces & Springs)
      const nodes = nodesRef.current;
      const edges = edgesRef.current;
      const nodeCount = nodes.length;

      const isHighScale = nodeCount > 500;
      const repulsionStrength = isHighScale ? 120 : 600;
      const springLength = isHighScale ? 25 : 80;
      const springStrength = 0.04;
      const damping = isHighScale ? 0.75 : 0.88;

      // 1. Center attraction force
      for (let i = 0; i < nodeCount; i++) {
        const n = nodes[i];
        n.vx -= n.x * 0.0008;
        n.vy -= n.y * 0.0008;
      }

      // 2. Pairwise Repulsion
      const step = isHighScale ? 3 : 1;
      for (let i = 0; i < nodeCount; i += step) {
        const n1 = nodes[i];
        const innerLimit = isHighScale ? Math.min(nodeCount, i + 30) : nodeCount;
        for (let j = i + 1; j < innerLimit; j++) {
          const n2 = nodes[j];
          const dx = n2.x - n1.x;
          const dy = n2.y - n1.y;
          const distSq = dx * dx + dy * dy + 1;
          if (distSq < 40000) {
            const dist = Math.sqrt(distSq);
            const force = repulsionStrength / distSq;
            const fx = (dx / dist) * force;
            const fy = (dy / dist) * force;
            n1.vx -= fx;
            n1.vy -= fy;
            n2.vx += fx;
            n2.vy += fy;
          }
        }
      }

      // 3. Edge Springs
      const nodeLookup = new Map<string, GraphNode>();
      for (let i = 0; i < nodeCount; i++) {
        nodeLookup.set(nodes[i].id, nodes[i]);
      }

      for (let i = 0; i < edges.length; i++) {
        const e = edges[i];
        const s = nodeLookup.get(e.source);
        const t = nodeLookup.get(e.target);
        if (s && t) {
          const dx = t.x - s.x;
          const dy = t.y - s.y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const force = (dist - springLength) * springStrength;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          s.vx += fx;
          s.vy += fy;
          t.vx -= fx;
          t.vy -= fy;
        }
      }

      // 4. Velocity integration
      for (let i = 0; i < nodeCount; i++) {
        const n = nodes[i];
        if (draggedNodeRef.current && draggedNodeRef.current.id === n.id) {
          n.vx = 0;
          n.vy = 0;
          continue;
        }
        n.vx *= damping;
        n.vy *= damping;
        n.x += n.vx;
        n.y += n.vy;
      }

      // 5. Canvas Render Pass
      ctx.save();
      ctx.clearRect(0, 0, width, height);

      ctx.fillStyle = '#050B14';
      ctx.fillRect(0, 0, width, height);

      ctx.translate(width / 2 + pan.x, height / 2 + pan.y);
      ctx.scale(zoom, zoom);

      // Subtle grid dots
      ctx.fillStyle = '#102236';
      const gridSize = 80;
      for (let x = -1000; x <= 1000; x += gridSize) {
        for (let y = -1000; y <= 1000; y += gridSize) {
          ctx.fillRect(x - 1, y - 1, 2, 2);
        }
      }

      // Draw Edges
      ctx.lineWidth = 1;
      for (let i = 0; i < edges.length; i++) {
        const e = edges[i];
        const s = nodeLookup.get(e.source);
        const t = nodeLookup.get(e.target);
        if (!s || !t) continue;

        ctx.strokeStyle =
          e.type === 'spawn'
            ? 'rgba(0, 210, 255, 0.45)'
            : e.type === 'connect'
            ? 'rgba(168, 85, 247, 0.45)'
            : e.type === 'inject'
            ? 'rgba(244, 63, 94, 0.6)'
            : 'rgba(71, 85, 105, 0.4)';

        ctx.beginPath();
        ctx.moveTo(s.x, s.y);
        ctx.lineTo(t.x, t.y);
        ctx.stroke();

        if (!isHighScale) {
          const dx = t.x - s.x;
          const dy = t.y - s.y;
          const angle = Math.atan2(dy, dx);
          const arrowDist = t.radius + 6;
          const arrowX = t.x - Math.cos(angle) * arrowDist;
          const arrowY = t.y - Math.sin(angle) * arrowDist;

          ctx.fillStyle = ctx.strokeStyle;
          ctx.beginPath();
          ctx.moveTo(arrowX, arrowY);
          ctx.lineTo(
            arrowX - 8 * Math.cos(angle - Math.PI / 6),
            arrowY - 8 * Math.sin(angle - Math.PI / 6)
          );
          ctx.lineTo(
            arrowX - 8 * Math.cos(angle + Math.PI / 6),
            arrowY - 8 * Math.sin(angle + Math.PI / 6)
          );
          ctx.closePath();
          ctx.fill();
        }
      }

      // Draw Nodes
      for (let i = 0; i < nodeCount; i++) {
        const n = nodes[i];

        if (typeFilter !== 'all' && n.type !== typeFilter) continue;
        if (tacticFilter !== 'all' && n.tactic !== tacticFilter) continue;

        const isMatch =
          searchQuery === '' ||
          n.label.toLowerCase().includes(searchQuery.toLowerCase()) ||
          (n.pid && String(n.pid).includes(searchQuery));

        const isSelected = selectedPid && n.pid === selectedPid;
        const isHovered = hoveredNode?.id === n.id;

        let fillStyle = '#0284c7';
        if (n.threatLevel === 'malicious') fillStyle = '#e11d48';
        else if (n.threatLevel === 'suspicious') fillStyle = '#f59e0b';
        else if (n.type === 'network') fillStyle = '#9333ea';
        else if (n.type === 'file') fillStyle = '#10b981';

        if (isSelected || isHovered) {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 8, 0, Math.PI * 2);
          ctx.fillStyle = isSelected ? 'rgba(0, 210, 255, 0.35)' : 'rgba(255, 255, 255, 0.2)';
          ctx.fill();
        }

        ctx.beginPath();
        ctx.arc(n.x, n.y, isMatch ? n.radius : Math.max(3, n.radius * 0.6), 0, Math.PI * 2);
        ctx.fillStyle = fillStyle;
        ctx.fill();

        ctx.lineWidth = isSelected ? 3 : 1.5;
        ctx.strokeStyle = isSelected ? '#38bdf8' : '#ffffff88';
        ctx.stroke();

        if ((!isHighScale || zoom >= 1.5 || isSelected || isHovered) && n.radius >= 10) {
          ctx.fillStyle = isMatch ? '#f8fafc' : '#64748b';
          ctx.font = '10px JetBrains Mono, monospace';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'top';
          ctx.fillText(n.label, n.x, n.y + n.radius + 4);
        }
      }

      ctx.restore();
      animId = requestAnimationFrame(render);
    };

    animId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(animId);
  }, [pan, zoom, typeFilter, tacticFilter, searchQuery, selectedPid, hoveredNode]);

  // Resize canvas when container dimensions change
  useEffect(() => {
    const handleResize = () => {
      const canvas = canvasRef.current;
      const container = containerRef.current;
      if (!canvas || !container) return;
      canvas.width = container.clientWidth;
      canvas.height = container.clientHeight;
    };

    handleResize();
    window.addEventListener('resize', handleResize);
    return () => window.removeEventListener('resize', handleResize);
  }, []);

  // Mouse Interaction Handlers
  const handleMouseDown = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mouseX = e.clientX - rect.left;
    const mouseY = e.clientY - rect.top;

    const graphX = (mouseX - canvas.width / 2 - pan.x) / zoom;
    const graphY = (mouseY - canvas.height / 2 - pan.y) / zoom;

    const nodes = nodesRef.current;
    let clickedNode: GraphNode | null = null;
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      const dx = graphX - n.x;
      const dy = graphY - n.y;
      if (dx * dx + dy * dy <= (n.radius + 4) * (n.radius + 4)) {
        clickedNode = n;
        break;
      }
    }

    if (clickedNode) {
      draggedNodeRef.current = clickedNode;
      if (clickedNode.pid && onSelectPid) {
        onSelectPid(clickedNode.pid);
      }
    } else {
      isDraggingRef.current = true;
      dragStartRef.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
    }
  };

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mouseX = e.clientX - rect.left;
    const mouseY = e.clientY - rect.top;

    if (isDraggingRef.current) {
      setPan({
        x: e.clientX - dragStartRef.current.x,
        y: e.clientY - dragStartRef.current.y,
      });
      return;
    }

    const graphX = (mouseX - canvas.width / 2 - pan.x) / zoom;
    const graphY = (mouseY - canvas.height / 2 - pan.y) / zoom;

    if (draggedNodeRef.current) {
      draggedNodeRef.current.x = graphX;
      draggedNodeRef.current.y = graphY;
      return;
    }

    const nodes = nodesRef.current;
    let foundHover: GraphNode | null = null;
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      const dx = graphX - n.x;
      const dy = graphY - n.y;
      if (dx * dx + dy * dy <= (n.radius + 4) * (n.radius + 4)) {
        foundHover = n;
        break;
      }
    }
    setHoveredNode(foundHover);
  };

  const handleMouseUp = () => {
    isDraggingRef.current = false;
    draggedNodeRef.current = null;
  };

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    e.preventDefault();
    const zoomFactor = e.deltaY < 0 ? 1.15 : 0.88;
    setZoom((prev) => Math.min(4.0, Math.max(0.15, prev * zoomFactor)));
  };

  return (
    <div ref={containerRef} className="relative flex flex-col h-full w-full bg-[#050B14] overflow-hidden select-none">
      {/* Top Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 bg-[#081220] border-b border-[#14304e] text-xs font-mono shrink-0 z-10">
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1.5 px-2 py-1 rounded bg-[#0a1c30] border border-[#173a5e] text-cyan-400">
            <Layers className="h-3.5 w-3.5" />
            <span className="font-bold">BEHAVIORAL CAUSALITY GRAPH</span>
          </div>

          <span className="text-[11px] text-slate-400">
            <strong className="text-cyan-300">{nodesRef.current.length}</strong> nodes /{' '}
            <strong className="text-purple-300">{edgesRef.current.length}</strong> edges
          </span>

          <span className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-[10px]">
            <Activity className="h-3 w-3 animate-pulse" />
            <span>{fps} FPS</span>
          </span>
        </div>

        {/* Filter & Search Controls */}
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search className="absolute left-2 top-2 h-3 w-3 text-slate-500" />
            <input
              type="text"
              placeholder="Search PID / name..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="bg-[#050c17] border border-[#173a5e] rounded px-2 py-1 pl-7 text-[11px] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-36"
            />
          </div>

          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="bg-[#050c17] border border-[#173a5e] rounded px-2 py-1 text-[11px] text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="all">All Types</option>
            <option value="process">Processes</option>
            <option value="network">Network Sinks</option>
            <option value="file">File Drops</option>
            <option value="registry">Registry</option>
          </select>

          <select
            value={tacticFilter}
            onChange={(e) => setTacticFilter(e.target.value)}
            className="bg-[#050c17] border border-[#173a5e] rounded px-2 py-1 text-[11px] text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="all">All Tactics</option>
            <option value="Execution">Execution</option>
            <option value="Persistence">Persistence</option>
            <option value="C2">C2</option>
            <option value="Exfiltration">Exfiltration</option>
          </select>

          <button
            onClick={() => setStressMode(!stressMode)}
            className={`px-2 py-1 rounded text-[10px] font-bold uppercase transition-all ${
              stressMode
                ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                : 'bg-slate-800 text-slate-400 border border-slate-700 hover:text-white'
            }`}
            title="Toggle 5,000+ Nodes WebGL/Canvas Benchmark"
          >
            {stressMode ? 'Stress Active (5k)' : 'Stress Mode (5k)'}
          </button>

          <div className="flex items-center gap-1 border-l border-[#173a5e] pl-2">
            <button
              onClick={() => setZoom((z) => Math.min(4.0, z * 1.25))}
              className="p-1 rounded bg-[#0a1c30] hover:bg-[#122e4d] text-slate-300"
              title="Zoom In"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => setZoom((z) => Math.max(0.15, z * 0.8))}
              className="p-1 rounded bg-[#0a1c30] hover:bg-[#122e4d] text-slate-300"
              title="Zoom Out"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={() => {
                setZoom(1.0);
                setPan({ x: 0, y: 0 });
              }}
              className="p-1 rounded bg-[#0a1c30] hover:bg-[#122e4d] text-slate-300"
              title="Reset View"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Main Graph Canvas */}
      <div className="relative flex-1 w-full h-full overflow-hidden cursor-grab active:cursor-grabbing">
        <canvas
          ref={canvasRef}
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onWheel={handleWheel}
          className="absolute inset-0 block w-full h-full"
        />

        {hoveredNode && (
          <div className="absolute bottom-4 left-4 p-3 rounded-xl bg-[#091524]/95 border border-[#1b436c] shadow-2xl backdrop-blur-md text-xs font-mono text-slate-200 pointer-events-none max-w-xs space-y-1">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-1">
              <span className="font-bold text-cyan-300">{hoveredNode.label}</span>
              <span
                className={`px-1.5 py-0.2 rounded text-[9px] uppercase font-bold ${
                  hoveredNode.threatLevel === 'malicious'
                    ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                    : hoveredNode.threatLevel === 'suspicious'
                    ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30'
                    : 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30'
                }`}
              >
                {hoveredNode.threatLevel}
              </span>
            </div>
            <div className="text-[10px] text-slate-400">Type: <span className="text-white">{hoveredNode.type}</span></div>
            {hoveredNode.pid && (
              <div className="text-[10px] text-slate-400">PID: <span className="text-cyan-400">{hoveredNode.pid}</span></div>
            )}
            {hoveredNode.tactic && (
              <div className="text-[10px] text-slate-400">Tactic: <span className="text-purple-400">{hoveredNode.tactic}</span></div>
            )}
            <div className="text-[9px] text-slate-500 italic pt-1">Click node to focus &amp; filter telemetry</div>
          </div>
        )}

        <div className="absolute bottom-4 right-4 px-2 py-1 rounded bg-[#06101c]/80 border border-[#14304e] font-mono text-[10px] text-slate-400 pointer-events-none">
          Scale: {Math.round(zoom * 100)}%
        </div>
      </div>
    </div>
  );
};
