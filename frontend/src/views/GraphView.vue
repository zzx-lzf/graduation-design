<template>
  <div :class="['graph-wrap', { fullscreen: isFullscreen }]">
    <GraphToolbar
      @filter="onFilter" @search="onSearch" @reset="onReset"
      @fullscreen="v => isFullscreen = v" @layout="onLayout" @export-img="exportImg"
    />

    <div style="position:relative; flex:1; overflow:hidden; border-radius:0 0 var(--radius-md) var(--radius-md);
                border:1px solid var(--border); border-top:none; background:var(--bg-base)">
      <!-- 加载遮罩 -->
      <div v-if="loading" style="position:absolute; inset:0; display:flex; align-items:center; justify-content:center;
                                  background:rgba(6,11,20,0.8); z-index:10; border-radius:0 0 var(--radius-md) var(--radius-md)">
        <div style="text-align:center">
          <div class="scan-anim" />
          <div style="color:var(--text-secondary); font-size:13px; margin-top:12px">构建图谱中...</div>
        </div>
      </div>

      <div ref="graphContainer" style="width:100%; height:100%" />

      <!-- 图例 -->
      <div class="legend">
        <div style="color:var(--text-muted); font-size:10px; font-weight:600; letter-spacing:0.5px; margin-bottom:6px">LEGEND</div>
        <div v-for="l in nodeLegend" :key="l.label" class="legend-item">
          <span class="legend-dot" :style="{ background: l.color }" />
          <span>{{ l.label }}</span>
        </div>
        <div style="margin-top:8px; border-top:1px solid var(--border); padding-top:6px">
          <div v-for="l in edgeLegend" :key="l.label" class="legend-item">
            <span class="legend-line" :style="{ background: l.color }" />
            <span>{{ l.label }}</span>
          </div>
        </div>
      </div>

      <!-- 解释模式 badge -->
      <transition name="fade">
        <div v-if="isExplainMode" class="explain-mode-badge" @click="exitExplainMode">
          🔍 解释模式 · 点击退出
        </div>
      </transition>

      <!-- 搜索定位提示 -->
      <transition name="fade">
        <div v-if="searchHit" class="search-toast">
          📍 已定位: {{ searchHit }}
        </div>
      </transition>

      <!-- 节点数统计 + 实时更新指示器 -->
      <div class="graph-stats">
        <span style="color:var(--text-muted); font-size:10px">{{ visibleNodes }} nodes · {{ visibleEdges }} edges</span>
        <span v-if="liveMode" style="display:inline-flex;align-items:center;gap:4px;margin-left:8px">
          <span class="live-dot" />
          <span style="color:var(--accent-green);font-size:10px">实时</span>
        </span>
        <span v-if="newNodeCount > 0" style="color:var(--accent-green);font-size:10px;margin-left:6px">
          +{{ newNodeCount }} 新节点
        </span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, onUnmounted, watch } from 'vue'
import { Graph } from '@antv/g6'
import axios from 'axios'
import GraphToolbar from '../components/GraphToolbar.vue'
import { explainHighlight, clearExplainHighlight } from '../composables/useExplainHighlight.js'

const props = defineProps({ riskyIds: { type: Set, default: () => new Set() } })
const emit = defineEmits(['node-click'])
const isExplainMode = ref(false)
const liveMode = ref(false)
const newNodeCount = ref(0)
let _liveTimer = null
let _lastDiffTime = new Date().toISOString()

const graphContainer = ref(null)
const isFullscreen = ref(false)
const loading = ref(true)
const searchHit = ref('')
const visibleNodes = ref(0)
const visibleEdges = ref(0)
let graph = null
let allNodes = [], allEdges = []
let activeTypes = new Set(['Host', 'Service', 'Domain', 'Vuln'])

const TYPE_COLOR = { Host: '#3b82f6', Service: '#10b981', Domain: '#f59e0b', Vuln: '#ef4444' }

const nodeLegend = [
  { label: 'Host',    color: '#3b82f6' },
  { label: 'Service', color: '#10b981' },
  { label: 'Domain',  color: '#f59e0b' },
  { label: 'Vuln',    color: '#ef4444' },
]
const edgeLegend = [
  { label: 'CONNECTS', color: '#3b82f6' },
  { label: 'RUNS',     color: '#10b981' },
  { label: 'QUERIES',  color: '#f59e0b' },
  { label: 'HAS_VULN', color: '#ef4444' },
]

function riskColor(risk) {
  if (risk >= 0.7) return '#ef4444'
  if (risk >= 0.4) return '#f59e0b'
  return null
}

function exitExplainMode() {
  isExplainMode.value = false
  clearExplainHighlight()
  rerender()
}

function buildData() {
  const filtered = allNodes.filter(n => activeTypes.has(n.type))
  const ids = new Set(filtered.map(n => n.id))
  const nodes = filtered.map(n => ({
    id: n.id,
    data: {
      label: n.label.length > 14 ? n.label.slice(0, 12) + '…' : n.label,
      type: n.type, risk: n.risk,
      fill: riskColor(n.risk) || TYPE_COLOR[n.type] || '#3b82f6',
      size: n.risk >= 0.7 ? 40 : n.risk >= 0.4 ? 30 : 22,
      _explainCenter: false, _explainSub: false, _explainDim: false,
    }
  }))
  const edges = allEdges
    .filter(e => ids.has(e.source) && ids.has(e.target))
    .map((e, i) => ({
      id: `e${i}`, source: e.source, target: e.target,
      data: { type: e.type }
    }))
  visibleNodes.value = nodes.length
  visibleEdges.value = edges.length
  return { nodes, edges }
}

const EDGE_COLOR = { CONNECTS: '#3b82f633', RUNS: '#10b98133', QUERIES: '#f59e0b33', HAS_VULN: '#ef444466', HTTP_REQ: '#8b5cf633' }

async function initGraph() {
  loading.value = true
  const res = await axios.get('/api/graph?limit=150')
  allNodes = res.data.nodes
  allEdges = res.data.edges
  const { nodes, edges } = buildData()

  graph = new Graph({
    container: graphContainer.value,
    autoFit: 'view',
    node: {
      style: {
        size: d => d.data._explainCenter ? 52 : d.data.size,
        fill: d => d.data._explainCenter ? '#f97316' : (d.data._explainDim ? '#1e2d42' : d.data.fill),
        stroke: d => d.data._explainCenter ? '#f97316' : (d.data.risk >= 0.7 ? '#ef4444' : 'rgba(255,255,255,0.08)'),
        lineWidth: d => d.data._explainCenter ? 3 : (d.data.risk >= 0.7 ? 2 : 1),
        shadowColor: d => d.data._explainCenter ? '#f9741666' : (d.data.risk >= 0.7 ? '#ef444466' : 'transparent'),
        shadowBlur: d => d.data._explainCenter ? 24 : (d.data.risk >= 0.7 ? 16 : 0),
        opacity: d => d.data._explainDim ? 0.2 : 1,
        labelText: d => d.data.label,
        labelFill: d => d.data._explainDim ? '#1e2d42' : '#7a9bbf',
        labelFontSize: 10,
        labelPlacement: 'bottom',
        labelOffsetY: 2,
      }
    },
    edge: {
      style: {
        stroke: d => EDGE_COLOR[d.data?.type] || '#1e2d4266',
        lineWidth: 1.5,
        endArrow: true,
        endArrowSize: 6,
        opacity: 0.8,
      }
    },
    layout: { type: 'force', preventOverlap: true, nodeSize: 44, linkDistance: 80, alpha: 0.3, alphaDecay: 0.028, maxIteration: 200 },
    behaviors: ['drag-canvas', 'zoom-canvas', 'drag-element', 'click-select'],
  })

  graph.setData({ nodes, edges })
  await graph.render()
  loading.value = false

  graph.on('node:click', e => emit('node-click', e.target.id))
}

async function rerender() {
  if (!graph) return
  graph.setData(buildData())
  await graph.render()
}

function onFilter(types) { activeTypes = types; rerender() }

function onSearch(kw) {
  if (!kw) { searchHit.value = ''; return }
  const node = allNodes.find(n => n.label.toLowerCase().includes(kw.toLowerCase()))
  if (node && graph) {
    searchHit.value = node.label
    graph.focusElement(node.id, { animation: { duration: 500 } })
    setTimeout(() => { searchHit.value = '' }, 2500)
  }
}

function onReset() { graph?.layout() }

function onLayout(type) {
  if (!graph) return
  graph.setLayout({ type, preventOverlap: true, nodeSize: 44 })
  graph.layout()
}

function exportImg() {
  if (!graph) return
  graph.toDataURL('image/png').then(url => {
    const a = document.createElement('a')
    a.href = url; a.download = 'threat-graph.png'; a.click()
  })
}

onMounted(() => {
  initGraph()
  // 启动增量轮询（30s 一次）
  _lastDiffTime = new Date().toISOString()
  _liveTimer = setInterval(pollDiff, 30000)
  liveMode.value = true
})

onUnmounted(() => {
  if (_liveTimer) clearInterval(_liveTimer)
})

async function pollDiff() {
  if (!graph) return
  try {
    const res = await axios.get(`/api/graph/diff?since=${encodeURIComponent(_lastDiffTime)}`)
    const diff = res.data
    if (diff.node_count > 0 || diff.edge_count > 0) {
      // 将新节点追加到 allNodes
      for (const n of diff.add_nodes) {
        if (!allNodes.find(x => x.id === n.id)) {
          allNodes.push({ id: n.id, label: n.label, type: n.type, risk: n.props?.intel_score || 0 })
        }
      }
      for (const e of diff.add_edges) {
        if (!allEdges.find(x => x.source === e.source && x.target === e.target && x.type === e.type)) {
          allEdges.push(e)
        }
      }
      newNodeCount.value = diff.node_count
      setTimeout(() => { newNodeCount.value = 0 }, 5000)
      rerender()
    }
    _lastDiffTime = diff.timestamp || new Date().toISOString()
  } catch { /* Neo4j 未连接时静默忽略 */ }
}

// 监听解释高亮
watch(() => props.riskyIds, rerender, { deep: true })
watch(explainHighlight, (hl) => {
  if (!hl || !graph) return
  isExplainMode.value = true
  const centerId = hl.nodeId
  const subIds = new Set(hl.subgraphNodeIds || [])
  subIds.add(centerId)

  // 更新节点样式：非相关节点降低透明度
  const data = graph.getData()
  const updatedNodes = data.nodes.map(n => {
    const isCenter = n.id === centerId
    const isSub = subIds.has(n.id)
    return {
      ...n,
      data: {
        ...n.data,
        _explainCenter: isCenter,
        _explainSub: isSub,
        _explainDim: !isSub,
      }
    }
  })
  graph.setData({ nodes: updatedNodes, edges: data.edges })
  graph.render().then(() => {
    graph.focusElement(centerId, { animation: { duration: 600 } })
  })
})
</script>

<style scoped>
.graph-wrap {
  display: flex;
  flex-direction: column;
  height: calc(100vh - 190px);
}
.graph-wrap.fullscreen {
  position: fixed;
  inset: 0;
  z-index: 1000;
  height: 100vh;
  background: var(--bg-base);
}
.legend {
  position: absolute;
  bottom: 12px;
  left: 12px;
  background: rgba(13,21,32,0.85);
  backdrop-filter: blur(8px);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
  font-size: 11px;
  color: var(--text-secondary);
}
.legend-item { display: flex; align-items: center; gap: 6px; margin-bottom: 4px; }
.legend-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
.legend-line { width: 16px; height: 2px; border-radius: 1px; flex-shrink: 0; }
.graph-stats {
  position: absolute;
  bottom: 12px;
  right: 12px;
  background: rgba(13,21,32,0.7);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 4px 10px;
  display: flex; align-items: center;
}
.live-dot {
  display: inline-block; width: 6px; height: 6px; border-radius: 50%;
  background: var(--accent-green); box-shadow: 0 0 4px var(--accent-green);
  animation: pulse-live 1.5s ease-in-out infinite;
}
@keyframes pulse-live {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.5; transform: scale(0.8); }
}
.search-toast {
  position: absolute;
  bottom: 48px;
  left: 50%;
  transform: translateX(-50%);
  background: var(--accent-blue);
  color: #fff;
  padding: 5px 16px;
  border-radius: 20px;
  font-size: 12px;
  white-space: nowrap;
}
.explain-mode-badge {
  position: absolute;
  top: 12px;
  right: 12px;
  background: rgba(249,115,22,0.15);
  border: 1px solid #f97316;
  color: #f97316;
  padding: 5px 14px;
  border-radius: 20px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s;
  z-index: 5;
}
.explain-mode-badge:hover { background: rgba(249,115,22,0.25); }
.loading-spinner {
  width: 48px; height: 48px;
  border: 3px solid var(--border);
  border-top-color: var(--accent-blue);
  border-radius: 50%;
  animation: spin 0.8s linear infinite;
  margin: 0 auto;
}
@keyframes spin { to { transform: rotate(360deg); } }
.fade-enter-active, .fade-leave-active { transition: opacity 0.3s; }
.fade-enter-from, .fade-leave-to { opacity: 0; }
</style>
