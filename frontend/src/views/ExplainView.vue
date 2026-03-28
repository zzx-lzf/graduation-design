<template>
  <div class="explain-page fade-in">
    <!-- 顶部控制栏 -->
    <div class="explain-header">
      <div>
        <div style="color:var(--text-primary);font-size:15px;font-weight:700">GNNExplainer 可解释性分析</div>
        <div style="color:var(--text-muted);font-size:11px;margin-top:2px">
          基于梯度×激活值的节点级解释 · 特征重要性 · 关键边识别 · 子图高亮联动
        </div>
      </div>
      <div style="display:flex;gap:10px;align-items:center">
        <div class="select-wrap">
          <span style="color:var(--text-muted);font-size:12px;white-space:nowrap">选择节点:</span>
          <select v-model="selectedId" class="node-select" @change="loadExplain">
            <option value="">-- 请选择节点 --</option>
            <option v-for="n in nodeList" :key="n.id" :value="n.id">
              {{ n.label }} · 风险 {{ (n.risk*100).toFixed(0) }}%
            </option>
          </select>
        </div>
        <button v-if="result" class="action-btn highlight-btn" @click="goHighlight">
          <span>🔗</span> 在图谱中高亮
        </button>
      </div>
    </div>

    <!-- 空状态 -->
    <div v-if="!result && !loading" class="empty-state">
      <div class="empty-icon">🔍</div>
      <div class="empty-title">选择节点查看 GNN 决策解释</div>
      <div class="empty-sub">系统将展示哪些特征和邻居边对预测结果影响最大</div>
      <div v-if="nodeList.length === 0" style="margin-top:12px;color:var(--accent-orange);font-size:12px">
        ⚠ 请先在威胁图谱页运行 GNN 分析
      </div>
    </div>

    <div v-if="loading" class="empty-state">
      <div style="font-size:32px;margin-bottom:8px">⏳</div>
      <div style="color:var(--text-secondary)">分析中...</div>
    </div>

    <template v-if="result && !loading">
      <!-- 第一行：风险仪表盘 + 解释摘要 -->
      <div class="row-2col">
        <!-- 风险仪表盘 -->
        <div class="card gauge-card">
          <div class="card-title">节点风险评估</div>
          <v-chart :option="gaugeOption" autoresize style="height:200px" />
          <div style="text-align:center;margin-top:-16px">
            <div :style="{color:riskColor(result.risk),fontSize:'13px',fontWeight:700}">
              {{ riskLabel(result.risk) }}
            </div>
            <div style="color:var(--text-muted);font-size:11px;margin-top:2px;font-family:var(--font-mono)">
              {{ result.node_id }}
            </div>
          </div>
        </div>

        <!-- 解释摘要卡片 -->
        <div class="card" style="flex:1;display:flex;flex-direction:column;gap:10px">
          <div class="card-title">决策摘要</div>
          <div class="summary-grid">
            <div class="summary-item" v-for="item in summaryItems" :key="item.label">
              <div :style="{color:item.color,fontSize:'20px',fontWeight:700,fontFamily:'var(--font-mono)'}">
                {{ item.value }}
              </div>
              <div style="color:var(--text-muted);font-size:10px;margin-top:2px">{{ item.label }}</div>
            </div>
          </div>
          <div class="explain-text">
            <span style="color:var(--accent-blue);font-size:11px;font-weight:600">GNN 解释: </span>
            <span style="color:var(--text-secondary);font-size:12px">{{ result.explanation }}</span>
          </div>
          <!-- 边类型注意力权重 -->
          <div>
            <div style="color:var(--text-muted);font-size:10px;font-weight:600;letter-spacing:0.5px;margin-bottom:6px">
              EDGE TYPE ATTENTION
            </div>
            <div style="display:flex;flex-wrap:wrap;gap:5px">
              <div v-for="(val, etype) in result.edge_type_attn" :key="etype" class="attn-chip"
                   :style="{borderColor: edgeTypeColor(etype)+'66', background: edgeTypeColor(etype)+'11'}">
                <span :style="{color:edgeTypeColor(etype),fontSize:'10px',fontWeight:600}">{{ etype }}</span>
                <span style="color:var(--text-secondary);font-size:10px;margin-left:4px">{{ (val*100).toFixed(0) }}%</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- 第二行：特征重要性 + 边类型注意力雷达 -->
      <div class="row-2col">
        <div class="card" style="flex:1.2">
          <div class="card-title">特征重要性（Top-5）</div>
          <div style="display:flex;flex-direction:column;gap:8px;margin-top:4px">
            <div v-for="(feat, i) in result.top_feats" :key="feat.name" class="feat-row">
              <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
                <span class="feat-rank">{{ i+1 }}</span>
                <span style="color:var(--text-primary);font-size:12px;font-weight:600">{{ feat.name }}</span>
                <span style="color:var(--text-muted);font-size:11px;margin-left:auto;font-family:var(--font-mono)">
                  {{ feat.score.toFixed(4) }}
                </span>
              </div>
              <div class="feat-bar-bg">
                <div class="feat-bar-fill"
                     :style="{
                       width: (feat.score / result.top_feats[0].score * 100) + '%',
                       background: featBarGradient(i),
                       animationDelay: (i * 0.1) + 's'
                     }" />
              </div>
            </div>
          </div>
        </div>

        <div class="card" style="flex:1">
          <div class="card-title">边类型注意力权重雷达</div>
          <v-chart :option="attnRadarOption" autoresize style="height:220px" />
        </div>
      </div>

      <!-- 第三行：传播路径时间线 + 子图节点列表 -->
      <div class="row-2col">
        <!-- 传播路径时间线 -->
        <div class="card" style="flex:1.3">
          <div class="card-title">2-hop 影响传播路径</div>
          <div class="timeline">
            <div v-for="(step, i) in propagationSteps" :key="i" class="timeline-item">
              <div class="timeline-dot" :style="{background: riskColor(step.risk), boxShadow: `0 0 6px ${riskColor(step.risk)}66`}" />
              <div class="timeline-line" v-if="i < propagationSteps.length - 1" />
              <div class="timeline-content">
                <div style="display:flex;align-items:center;gap:8px">
                  <span class="hop-badge">Hop {{ i }}</span>
                  <span style="color:var(--text-primary);font-size:12px;font-family:var(--font-mono)">{{ step.id }}</span>
                  <span :style="{color:riskColor(step.risk),fontSize:'11px',fontWeight:600,marginLeft:'auto'}">
                    {{ (step.risk*100).toFixed(0) }}%
                  </span>
                </div>
                <div style="color:var(--text-muted);font-size:11px;margin-top:3px">{{ step.desc }}</div>
              </div>
            </div>
          </div>
        </div>

        <!-- 子图节点列表 -->
        <div class="card" style="flex:1">
          <div class="card-title">关键邻居节点</div>
          <div style="display:flex;flex-direction:column;gap:5px;margin-top:4px">
            <div v-for="node in result.subgraph_nodes" :key="node.id"
                 class="subgraph-node" :class="{center: node.is_center}">
              <div style="display:flex;align-items:center;gap:7px">
                <div class="node-type-dot" :style="{background: node.is_center ? riskColor(node.risk) : 'var(--accent-blue)'}" />
                <span style="font-size:11px;font-family:var(--font-mono);color:var(--text-primary)">{{ node.id }}</span>
                <span v-if="node.is_center" class="center-badge">中心节点</span>
              </div>
              <div class="mini-risk-bar">
                <div :style="{width:(node.risk*100)+'%', background:riskColor(node.risk)}" class="mini-risk-fill" />
              </div>
            </div>
            <div v-if="result.subgraph_nodes.length <= 1" style="color:var(--text-muted);font-size:12px;padding:12px 0;text-align:center">
              运行 GNN 分析后可查看邻居节点
            </div>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { use } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { GaugeChart, RadarChart } from 'echarts/charts'
import { TooltipComponent, LegendComponent, RadarComponent } from 'echarts/components'
import VChart from 'vue-echarts'
import axios from 'axios'
import { message } from 'ant-design-vue'
import { setExplainHighlight } from '../composables/useExplainHighlight.js'

use([CanvasRenderer, GaugeChart, RadarChart, TooltipComponent, LegendComponent, RadarComponent])

const emit = defineEmits(['go-graph'])

const selectedId = ref('')
const result = ref(null)
const loading = ref(false)
const nodeList = ref([])

function riskColor(r) {
  if (r >= 0.7) return '#ef4444'
  if (r >= 0.4) return '#f59e0b'
  return '#10b981'
}
function riskLabel(r) {
  if (r >= 0.7) return '高危节点'
  if (r >= 0.4) return '中危节点'
  return '低危节点'
}
const EDGE_COLORS = {
  CONNECTS: '#ef4444', QUERIES: '#f59e0b', HAS_VULN: '#8b5cf6',
  RUNS: '#3b82f6', HTTP_REQ: '#06b6d4', RESOLVES_TO: '#10b981',
}
function edgeTypeColor(etype) { return EDGE_COLORS[etype] || '#64748b' }

const featGradients = [
  'linear-gradient(90deg,#ef4444,#f97316)',
  'linear-gradient(90deg,#f59e0b,#eab308)',
  'linear-gradient(90deg,#3b82f6,#06b6d4)',
  'linear-gradient(90deg,#8b5cf6,#a78bfa)',
  'linear-gradient(90deg,#10b981,#34d399)',
]
function featBarGradient(i) { return featGradients[i % featGradients.length] }

const gaugeOption = computed(() => {
  if (!result.value) return {}
  const r = result.value.risk
  const color = riskColor(r)
  return {
    backgroundColor: 'transparent',
    series: [{
      type: 'gauge',
      startAngle: 200, endAngle: -20,
      min: 0, max: 1,
      radius: '88%',
      center: ['50%', '60%'],
      pointer: { length: '55%', width: 4, itemStyle: { color } },
      progress: { show: true, width: 10, itemStyle: { color } },
      axisLine: { lineStyle: { width: 10, color: [[1, '#1e2d42']] } },
      axisTick: { show: false },
      splitLine: { show: false },
      axisLabel: { show: false },
      detail: {
        valueAnimation: true,
        formatter: v => `${(v * 100).toFixed(1)}%`,
        color, fontSize: 22, fontWeight: 700, fontFamily: 'monospace',
        offsetCenter: [0, '20%'],
      },
      data: [{ value: r }],
    }],
  }
})

const attnRadarOption = computed(() => {
  if (!result.value?.edge_type_attn) return {}
  const attn = result.value.edge_type_attn
  const keys = Object.keys(attn)
  return {
    backgroundColor: 'transparent',
    tooltip: { trigger: 'item', backgroundColor: '#fff', borderColor: '#e2e8f0', textStyle: { color: '#0f172a' } },
    radar: {
      indicator: keys.map(k => ({ name: k, max: 1 })),
      shape: 'polygon', splitNumber: 3,
      axisName: { color: '#475569', fontSize: 10 },
      splitLine: { lineStyle: { color: '#1e2d42' } },
      splitArea: { areaStyle: { color: ['rgba(30,45,66,0.4)', 'transparent'] } },
      axisLine: { lineStyle: { color: '#1e2d42' } },
    },
    series: [{
      type: 'radar',
      data: [{
        value: keys.map(k => attn[k]),
        name: '注意力权重',
        lineStyle: { color: '#3b82f6', width: 2 },
        areaStyle: { color: 'rgba(59,130,246,0.15)' },
        itemStyle: { color: '#3b82f6' },
        symbol: 'circle', symbolSize: 5,
      }],
    }],
  }
})

const summaryItems = computed(() => {
  if (!result.value) return []
  const r = result.value
  return [
    { label: '风险评分', value: (r.risk * 100).toFixed(1) + '%', color: riskColor(r.risk) },
    { label: '关键特征数', value: r.top_feats?.length || 0, color: '#3b82f6' },
    { label: '关键边数', value: r.top_edges?.length || 0, color: '#f59e0b' },
    { label: '子图节点', value: r.subgraph_nodes?.length || 1, color: '#10b981' },
  ]
})

const propagationSteps = computed(() => {
  if (!result.value) return []
  const r = result.value
  const steps = [{ id: r.node_id, risk: r.risk, desc: '目标节点（分析起点）' }]
  if (r.top_edges?.length > 0) {
    r.top_edges.slice(0, 3).forEach((e, i) => {
      steps.push({
        id: `节点 #${e.dst ?? e.src}`,
        risk: Math.max(0, r.risk - 0.1 * (i + 1)),
        desc: `通过边传播，重要性 ${e.score?.toFixed(3) || '—'}`,
      })
    })
  } else {
    const attn = r.edge_type_attn || {}
    const topEdge = Object.entries(attn).sort((a, b) => b[1] - a[1])[0]
    if (topEdge) {
      steps.push({ id: '邻居节点 (1-hop)', risk: r.risk * 0.7, desc: `主要通过 ${topEdge[0]} 边传播影响` })
      steps.push({ id: '邻居节点 (2-hop)', risk: r.risk * 0.4, desc: '二阶邻居，影响衰减' })
    }
  }
  return steps
})

async function loadExplain() {
  if (!selectedId.value) return
  loading.value = true
  try {
    const res = await axios.get(`/api/explain/${selectedId.value}`)
    result.value = res.data
  } catch (e) {
    if (e.response?.status === 400) {
      message.warning('请先在威胁图谱页运行 GNN 分析')
    } else {
      message.error('加载解释数据失败')
    }
  } finally {
    loading.value = false
  }
}

async function loadNodeList() {
  try {
    const res = await axios.get('/api/analyze/result')
    if (res.data.analyzed) {
      nodeList.value = (res.data.risky_nodes || []).map(n => ({ id: n.id, label: n.id, risk: n.risk }))
      if (nodeList.value.length > 0 && !selectedId.value) {
        selectedId.value = nodeList.value[0].id
        await loadExplain()
      }
    }
  } catch { /* 未分析时忽略 */ }
}

function goHighlight() {
  if (!result.value) return
  setExplainHighlight(
    result.value.node_id,
    result.value.top_edges || [],
    result.value.subgraph_nodes?.map(n => n.id) || []
  )
  emit('go-graph')
  message.success('已在图谱中高亮目标节点')
}

onMounted(loadNodeList)
</script>

<style scoped>
.explain-page { display: flex; flex-direction: column; gap: 12px; padding-bottom: 16px; }
.explain-header {
  display: flex; justify-content: space-between; align-items: center;
  padding: 12px 16px; background: var(--bg-card);
  border: 1px solid var(--border); border-radius: var(--radius-md);
  box-shadow: var(--shadow-sm);
}
.select-wrap { display: flex; align-items: center; gap: 8px; }
.node-select {
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-primary); padding: 5px 10px; border-radius: var(--radius-sm);
  font-size: 12px; cursor: pointer; min-width: 200px; outline: none; transition: border-color 0.15s;
}
.node-select:focus { border-color: var(--accent-blue); }
.action-btn {
  padding: 5px 14px; border-radius: var(--radius-sm); font-size: 12px;
  cursor: pointer; transition: all 0.15s; border: 1px solid;
  display: flex; align-items: center; gap: 5px;
}
.highlight-btn { background: rgba(59,130,246,0.1); border-color: var(--accent-blue); color: var(--accent-blue); }
.highlight-btn:hover { background: rgba(59,130,246,0.2); }
.empty-state {
  padding: 80px 0; text-align: center;
  background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md);
}
.empty-icon { font-size: 48px; margin-bottom: 12px; opacity: 0.3; }
.empty-title { color: var(--text-secondary); font-size: 14px; font-weight: 600; }
.empty-sub { color: var(--text-muted); font-size: 12px; margin-top: 6px; }
.row-2col { display: flex; gap: 12px; }
.card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 14px 16px; box-shadow: var(--shadow-sm);
}
.card-title {
  color: var(--text-secondary); font-size: 11px; font-weight: 600;
  letter-spacing: 0.5px; text-transform: uppercase; margin-bottom: 10px;
}
.gauge-card { min-width: 200px; max-width: 240px; }
.summary-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.summary-item {
  background: var(--bg-surface); border: 1px solid var(--border);
  border-radius: var(--radius-sm); padding: 8px 12px; text-align: center;
}
.explain-text {
  background: var(--bg-surface); border: 1px solid var(--border);
  border-radius: var(--radius-sm); padding: 8px 12px; line-height: 1.5;
}
.attn-chip {
  display: inline-flex; align-items: center; padding: 3px 8px;
  border-radius: 20px; border: 1px solid;
}
.feat-row { padding: 4px 0; }
.feat-rank {
  width: 18px; height: 18px; border-radius: 50%;
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-muted); font-size: 10px; font-weight: 700;
  display: flex; align-items: center; justify-content: center; flex-shrink: 0;
}
.feat-bar-bg { height: 6px; background: var(--bg-surface); border-radius: 3px; overflow: hidden; }
.feat-bar-fill { height: 100%; border-radius: 3px; animation: growBar 0.8s ease-out both; }
@keyframes growBar { from { width: 0 !important; } }
.timeline { display: flex; flex-direction: column; gap: 0; }
.timeline-item { display: flex; gap: 12px; position: relative; padding-bottom: 12px; }
.timeline-item:last-child { padding-bottom: 0; }
.timeline-dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; margin-top: 4px; }
.timeline-line { position: absolute; left: 4px; top: 14px; bottom: 0; width: 2px; background: var(--border); }
.timeline-content { flex: 1; }
.hop-badge {
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-muted); font-size: 10px; padding: 1px 6px; border-radius: 10px;
}
.subgraph-node {
  display: flex; flex-direction: column; gap: 4px;
  padding: 7px 10px; border-radius: var(--radius-sm);
  background: var(--bg-surface); border: 1px solid var(--border); transition: border-color 0.15s;
}
.subgraph-node.center { border-color: var(--accent-blue); background: rgba(59,130,246,0.05); }
.node-type-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
.center-badge {
  background: rgba(59,130,246,0.15); color: var(--accent-blue);
  font-size: 10px; padding: 1px 6px; border-radius: 10px; font-weight: 600;
}
.mini-risk-bar { height: 3px; background: var(--border); border-radius: 2px; overflow: hidden; }
.mini-risk-fill { height: 100%; border-radius: 2px; transition: width 0.8s ease; }
</style>
