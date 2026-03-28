<template>
  <div style="min-height:100vh; background:var(--bg-base); display:flex; flex-direction:column">
    <!-- Header -->
    <header style="height:56px; background:var(--bg-surface); border-bottom:1px solid var(--border);
                   display:flex; align-items:center; padding:0 20px; gap:16px; flex-shrink:0;
                   position:sticky; top:0; z-index:100; box-shadow:var(--shadow-sm)">
      <div style="display:flex; align-items:center; gap:10px">
        <div style="width:32px; height:32px; background:linear-gradient(135deg,#2563eb,#0891b2);
                    border-radius:8px; display:flex; align-items:center; justify-content:center; font-size:16px">
          🛡
        </div>
        <div>
          <div style="color:var(--text-primary); font-size:14px; font-weight:700; line-height:1.2">网络安全态势感知系统</div>
          <div style="color:var(--text-muted); font-size:10px; font-family:var(--font-mono)">HeteroGNN · GraphSAGE · Neo4j</div>
        </div>
      </div>

      <div style="width:1px; height:28px; background:var(--border); margin:0 4px" />

      <!-- 页面导航 -->
      <nav style="display:flex; gap:2px">
        <button
          v-for="tab in tabs" :key="tab.key"
          class="nav-tab" :class="{ active: activeTab === tab.key }"
          @click="activeTab = tab.key"
        >{{ tab.label }}</button>
      </nav>

      <!-- 状态指示 -->
      <div style="display:flex; align-items:center; gap:6px">
        <span :style="{ width:'7px', height:'7px', borderRadius:'50%', background: stats.analyzed ? 'var(--accent-green)' : 'var(--text-muted)',
                        boxShadow: stats.analyzed ? '0 0 6px var(--accent-green)' : 'none', display:'inline-block' }" />
        <span style="color:var(--text-secondary); font-size:12px">{{ stats.analyzed ? 'GNN 已分析' : '待分析' }}</span>
      </div>

      <!-- 实时统计 -->
      <div style="display:flex; gap:20px; margin-left:8px">
        <div v-for="s in headerStats" :key="s.key" style="text-align:center">
          <div :style="{ color: s.color, fontSize:'16px', fontWeight:700, fontFamily:'var(--font-mono)', lineHeight:1 }">
            {{ s.val }}
          </div>
          <div style="color:var(--text-muted); font-size:10px; margin-top:1px">{{ s.label }}</div>
        </div>
      </div>

      <div style="margin-left:auto; display:flex; gap:8px; align-items:center">
        <template v-if="activeTab === 'graph'">
          <a-button size="small" style="border-color:var(--border); color:var(--text-secondary)"
                    @click="exportReport" :disabled="!stats.analyzed">
            📄 导出报告
          </a-button>
          <a-button
            type="primary" size="small"
            :loading="analyzing"
            @click="runAnalysis"
            style="background:linear-gradient(135deg,#dc2626,#b91c1c); border:none; font-weight:600; padding:0 16px"
          >
            ▶ 运行 GNN 分析
          </a-button>
        </template>
      </div>
    </header>

    <!-- 统计栏（仅图谱页显示） -->
    <StatsBar v-if="activeTab === 'graph'" :stats="stats" :risky-count="riskyNodes.length" style="padding:12px 20px 0" />

    <!-- 图谱主体 -->
    <div v-if="activeTab === 'graph'" style="display:flex; flex:1; gap:12px; padding:12px 20px 16px; min-height:0">
      <!-- 图谱 -->
      <div style="flex:1; min-width:0">
        <GraphView :risky-ids="riskyIds" @node-click="onNodeClick" />
      </div>

      <!-- 右侧面板 -->
      <div style="width:300px; flex-shrink:0; display:flex; flex-direction:column; gap:10px; overflow-y:auto;
                  max-height:calc(100vh - 180px)">
        <NodeDetail v-if="selectedNode" :node="selectedNode"
                    @back="selectedNode=null" @open-modal="modalNode=selectedNode" />
        <RiskPanel v-else :risky-nodes="riskyNodes" :clusters="clusters" @select="onSelectNode" />
      </div>
    </div>

    <!-- 实验分析页 -->
    <div v-if="activeTab === 'experiment'" style="flex:1; overflow-y:auto; padding:12px 20px 16px">
      <ExperimentView />
    </div>

    <!-- 多数据集页 -->
    <div v-if="activeTab === 'dataset'" style="flex:1; overflow-y:auto; padding:12px 20px 16px">
      <DatasetView />
    </div>

    <!-- 可解释性页 -->
    <div v-if="activeTab === 'explain'" style="flex:1; overflow-y:auto; padding:12px 20px 16px">
      <ExplainView @go-graph="activeTab = 'graph'" />
    </div>

    <!-- 案例分析页 -->
    <div v-if="activeTab === 'case'" style="flex:1; overflow-y:auto; padding:12px 20px 16px">
      <CaseStudyView />
    </div>

    <!-- 威胁情报页 -->
    <div v-if="activeTab === 'intel'" style="flex:1; overflow-y:auto; padding:12px 20px 16px">
      <IntelView />
    </div>

    <!-- 弹窗 -->
    <AnalysisLoader :visible="analyzing" @done="onAnalysisDone" />
    <ThreatModal :node="modalNode" @close="modalNode=null" />
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import axios from 'axios'
import { message } from 'ant-design-vue'
import GraphView from './views/GraphView.vue'
import RiskPanel from './views/RiskPanel.vue'
import NodeDetail from './views/NodeDetail.vue'
import StatsBar from './components/StatsBar.vue'
import AnalysisLoader from './components/AnalysisLoader.vue'
import ThreatModal from './components/ThreatModal.vue'
import ExperimentView from './views/ExperimentView.vue'
import DatasetView from './views/DatasetView.vue'
import ExplainView from './views/ExplainView.vue'
import CaseStudyView from './views/CaseStudyView.vue'
import IntelView from './views/IntelView.vue'

const activeTab = ref('graph')
const tabs = [
  { key: 'graph',      label: '🗺 威胁图谱' },
  { key: 'experiment', label: '📊 实验分析' },
  { key: 'dataset',    label: '🌐 多数据集' },
  { key: 'explain',    label: '🔍 可解释性' },
  { key: 'case',       label: '🎯 案例分析' },
  { key: 'intel',      label: '🛰 威胁情报' },
]

const stats = ref({ nodes: 0, edges: 0, hosts: 0, vulns: 0, analyzed: false })
const riskyNodes = ref([])
const clusters = ref([])
const riskyIds = ref(new Set())
const selectedNode = ref(null)
const modalNode = ref(null)
const analyzing = ref(false)
let _pendingResult = null

const headerStats = computed(() => [
  { key: 'nodes',  val: stats.value.nodes,        color: 'var(--accent-blue)',   label: '节点' },
  { key: 'edges',  val: stats.value.edges,         color: 'var(--accent-cyan)',   label: '关联边' },
  { key: 'risky',  val: riskyNodes.value.length,   color: 'var(--accent-red)',    label: '高风险' },
  { key: 'vulns',  val: stats.value.vulns,         color: 'var(--accent-orange)', label: '漏洞' },
])

onMounted(async () => {
  try {
    const [s, r] = await Promise.all([
      axios.get('/api/graph/stats'),
      axios.get('/api/analyze/result'),
    ])
    stats.value = s.data
    if (r.data.analyzed) applyResult(r.data)
  } catch { message.error('连接后端失败，请确认服务已启动') }
})

async function runAnalysis() {
  analyzing.value = true
  _pendingResult = null
  try {
    const res = await axios.post('/api/analyze')
    _pendingResult = res.data
  } catch {
    analyzing.value = false
    message.error('分析失败，请检查后端服务')
  }
}

function onAnalysisDone() {
  analyzing.value = false
  if (_pendingResult) {
    applyResult(_pendingResult)
    stats.value.analyzed = true
    message.success(`发现 ${_pendingResult.risky_count} 个高风险节点`)
    _pendingResult = null
  }
}

function applyResult(data) {
  riskyNodes.value = data.risky_nodes || []
  clusters.value = data.attack_clusters || []
  riskyIds.value = new Set(riskyNodes.value.map(n => n.id))
}

async function onNodeClick(nodeId) {
  try {
    const res = await axios.get(`/api/node/${nodeId}`)
    selectedNode.value = res.data
    if (res.data.risk >= 0.7) modalNode.value = res.data
  } catch { message.warning('节点信息获取失败') }
}

function onSelectNode(node) {
  selectedNode.value = node
  if (node.risk >= 0.7) modalNode.value = node
}

function exportReport() {
  const report = {
    generated_at: new Date().toISOString(),
    system: '基于轻量化GNN的网络安全态势感知系统',
    summary: {
      total_nodes: stats.value.nodes,
      total_edges: stats.value.edges,
      high_risk_nodes: riskyNodes.value.length,
      vulnerabilities: stats.value.vulns,
      attack_clusters: clusters.value.length,
    },
    high_risk_nodes: riskyNodes.value,
    attack_clusters: clusters.value,
  }
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `threat-report-${new Date().toISOString().slice(0,10)}.json`
  a.click()
  URL.revokeObjectURL(url)
  message.success('报告已导出')
}
</script>

<style>
.nav-tab {
  padding: 4px 14px; border-radius: 6px; border: none; cursor: pointer;
  font-size: 12px; font-weight: 500; transition: all 0.15s;
  background: transparent; color: var(--text-muted);
}
.nav-tab:hover { background: var(--bg-hover); color: var(--text-secondary); }
.nav-tab.active { background: rgba(59,130,246,0.15); color: var(--accent-blue); }
</style>
