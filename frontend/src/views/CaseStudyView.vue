<template>
  <div class="case-page fade-in">
    <!-- 场景选择器 -->
    <div class="case-header">
      <div>
        <div style="color:var(--text-primary);font-size:15px;font-weight:700">攻击案例分析</div>
        <div style="color:var(--text-muted);font-size:11px;margin-top:2px">
          预置真实攻击场景 · MITRE ATT&CK 映射 · GNN 检测效果验证
        </div>
      </div>
      <div style="display:flex;gap:8px">
        <button v-for="c in caseList" :key="c.id"
                class="case-tab" :class="{active: activeCase?.id === c.id}"
                @click="selectCase(c.id)">
          <span class="severity-dot" :style="{background: severityColor(c.severity)}" />
          {{ c.title }}
        </button>
      </div>
    </div>

    <div v-if="!activeCase" class="empty-state">
      <div style="font-size:40px;opacity:0.3;margin-bottom:12px">🎯</div>
      <div style="color:var(--text-secondary);font-size:14px">选择一个攻击场景开始分析</div>
    </div>

    <template v-if="activeCase">
      <!-- 场景概览卡片行 -->
      <div class="metrics-row">
        <div class="metric-card" v-for="m in metricCards" :key="m.label">
          <div :style="{color:m.color,fontSize:'22px',fontWeight:700,fontFamily:'var(--font-mono)'}">{{ m.value }}</div>
          <div style="color:var(--text-muted);font-size:10px;margin-top:3px">{{ m.label }}</div>
        </div>
        <div class="metric-card" style="flex:2;align-items:flex-start">
          <div style="color:var(--text-muted);font-size:10px;font-weight:600;letter-spacing:0.5px;margin-bottom:4px">MITRE ATT&CK</div>
          <div style="color:var(--accent-blue);font-size:12px;font-weight:600">{{ activeCase.mitre_tactic }}</div>
          <div style="color:var(--text-muted);font-size:11px;margin-top:2px">{{ activeCase.description }}</div>
        </div>
      </div>

      <!-- 主体：时间线 + 桑基图 -->
      <div class="main-row">
        <!-- 左：时间线播放器 -->
        <div class="card timeline-card">
          <div class="card-title" style="display:flex;justify-content:space-between;align-items:center">
            <span>攻击时间线</span>
            <div style="display:flex;gap:6px;align-items:center">
              <span style="color:var(--text-muted);font-size:11px">步骤 {{ currentStep + 1 }} / {{ activeCase.steps.length }}</span>
              <button class="ctrl-btn" @click="prevStep" :disabled="currentStep === 0">‹</button>
              <button class="ctrl-btn play-btn" @click="togglePlay">{{ playing ? '⏸' : '▶' }}</button>
              <button class="ctrl-btn" @click="nextStep" :disabled="currentStep >= activeCase.steps.length - 1">›</button>
              <button class="ctrl-btn" @click="resetPlay" title="重置">↺</button>
            </div>
          </div>

          <!-- 进度条 -->
          <div class="progress-bar" @click="onProgressClick">
            <div class="progress-fill" :style="{width: progressPct + '%'}" />
            <div class="progress-thumb" :style="{left: progressPct + '%'}" />
          </div>

          <!-- 步骤列表 -->
          <div class="steps-list">
            <div v-for="(step, i) in activeCase.steps" :key="i"
                 class="step-item" :class="{active: i === currentStep, past: i < currentStep}"
                 @click="currentStep = i; stopPlay()">
              <div class="step-left">
                <div class="step-dot" :style="{background: i <= currentStep ? riskColor(step.risk) : 'var(--border)',
                                               boxShadow: i === currentStep ? `0 0 8px ${riskColor(step.risk)}` : 'none'}" />
                <div class="step-line" v-if="i < activeCase.steps.length - 1"
                     :style="{background: i < currentStep ? riskColor(step.risk) : 'var(--border)'}" />
              </div>
              <div class="step-body">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                  <span class="step-time">{{ step.time }}</span>
                  <span style="color:var(--text-primary);font-size:12px;font-weight:600">{{ step.event }}</span>
                  <span class="tactic-badge">{{ step.tactic }}</span>
                  <span :style="{color:riskColor(step.risk),fontSize:'11px',fontWeight:700,marginLeft:'auto'}">
                    {{ (step.risk*100).toFixed(0) }}%
                  </span>
                </div>
                <div v-if="i === currentStep" class="step-desc">{{ step.desc }}</div>
                <div v-if="i === currentStep" style="display:flex;gap:5px;flex-wrap:wrap;margin-top:5px">
                  <span v-for="n in step.nodes" :key="n" class="node-chip">{{ n }}</span>
                  <span class="edge-chip">{{ step.edge_type }}</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- 右：桑基图 + 检测指标 -->
        <div style="display:flex;flex-direction:column;gap:12px;flex:1;min-width:0">
          <!-- 桑基图 -->
          <div class="card">
            <div class="card-title">攻击阶段流转（Sankey）</div>
            <v-chart :option="sankeyOption" autoresize style="height:220px" />
          </div>

          <!-- 当前步骤详情 -->
          <div class="card step-detail-card">
            <div class="card-title">当前步骤详情</div>
            <div v-if="currentStepData" style="display:flex;flex-direction:column;gap:10px">
              <!-- 风险进度条 -->
              <div>
                <div style="display:flex;justify-content:space-between;margin-bottom:4px">
                  <span style="color:var(--text-muted);font-size:11px">风险评分</span>
                  <span :style="{color:riskColor(currentStepData.risk),fontWeight:700,fontSize:'12px',fontFamily:'var(--font-mono)'}">
                    {{ (currentStepData.risk*100).toFixed(1) }}%
                  </span>
                </div>
                <div class="risk-bar-bg">
                  <div class="risk-bar-fill" :style="{width:(currentStepData.risk*100)+'%', background:riskColor(currentStepData.risk)}" />
                </div>
              </div>
              <!-- 涉及节点 -->
              <div>
                <div style="color:var(--text-muted);font-size:10px;font-weight:600;letter-spacing:0.5px;margin-bottom:5px">涉及节点</div>
                <div style="display:flex;gap:5px;flex-wrap:wrap">
                  <span v-for="n in currentStepData.nodes" :key="n" class="node-chip-lg">{{ n }}</span>
                </div>
              </div>
              <!-- ATT&CK 技术 -->
              <div style="background:rgba(59,130,246,0.06);border:1px solid rgba(59,130,246,0.2);border-radius:6px;padding:8px 12px">
                <div style="color:var(--accent-blue);font-size:10px;font-weight:600;margin-bottom:3px">ATT&CK 技术</div>
                <div style="color:var(--text-secondary);font-size:12px">{{ currentStepData.tactic }}</div>
              </div>
            </div>
          </div>

          <!-- GNN 检测结果 -->
          <div class="card">
            <div class="card-title">GNN 检测效果</div>
            <div class="detect-grid">
              <div class="detect-item">
                <v-chart :option="gaugeOpt(activeCase.gnn_f1, 'F1-Score', '#3b82f6')" autoresize style="height:100px" />
              </div>
              <div class="detect-item">
                <v-chart :option="gaugeOpt(1 - activeCase.false_positive_rate, '准确率', '#10b981')" autoresize style="height:100px" />
              </div>
              <div class="detect-item" style="display:flex;flex-direction:column;justify-content:center;gap:6px;padding:8px">
                <div>
                  <div style="color:var(--text-muted);font-size:10px">检测延迟</div>
                  <div style="color:var(--accent-cyan);font-size:18px;font-weight:700;font-family:var(--font-mono)">
                    {{ activeCase.detection_time_ms }}ms
                  </div>
                </div>
                <div>
                  <div style="color:var(--text-muted);font-size:10px">命中节点</div>
                  <div style="color:var(--accent-orange);font-size:18px;font-weight:700;font-family:var(--font-mono)">
                    {{ activeCase.hit_nodes }}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onUnmounted } from 'vue'
import { use } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { SankeyChart, GaugeChart } from 'echarts/charts'
import { TooltipComponent } from 'echarts/components'
import VChart from 'vue-echarts'
import axios from 'axios'

use([CanvasRenderer, SankeyChart, GaugeChart, TooltipComponent])

const caseList = ref([])
const activeCase = ref(null)
const currentStep = ref(0)
const playing = ref(false)
let playTimer = null

function riskColor(r) {
  if (r >= 0.7) return '#ef4444'
  if (r >= 0.4) return '#f59e0b'
  return '#10b981'
}
function severityColor(s) {
  return s === 'high' ? '#ef4444' : s === 'medium' ? '#f59e0b' : '#10b981'
}

const progressPct = computed(() => {
  if (!activeCase.value) return 0
  return (currentStep.value / (activeCase.value.steps.length - 1)) * 100
})

const currentStepData = computed(() => activeCase.value?.steps[currentStep.value])

const metricCards = computed(() => {
  if (!activeCase.value) return []
  return [
    { label: '严重等级', value: activeCase.value.severity === 'high' ? '高危' : '中危', color: severityColor(activeCase.value.severity) },
    { label: '持续时长', value: `${Math.floor(activeCase.value.duration_s/60)}m${activeCase.value.duration_s%60}s`, color: 'var(--accent-cyan)' },
    { label: '检测延迟', value: `${activeCase.value.detection_time_ms}ms`, color: 'var(--accent-blue)' },
    { label: 'GNN F1', value: activeCase.value.gnn_f1.toFixed(3), color: 'var(--accent-green)' },
    { label: '误报率', value: `${(activeCase.value.false_positive_rate*100).toFixed(1)}%`, color: 'var(--accent-orange)' },
  ]
})

const sankeyOption = computed(() => {
  if (!activeCase.value?.sankey) return {}
  const s = activeCase.value.sankey
  const colors = ['#3b82f6','#f59e0b','#ef4444','#10b981','#8b5cf6','#06b6d4']
  return {
    backgroundColor: 'transparent',
    tooltip: { trigger: 'item', backgroundColor: '#fff', borderColor: '#e2e8f0', textStyle: { color: '#0f172a' } },
    series: [{
      type: 'sankey',
      layout: 'none',
      emphasis: { focus: 'adjacency' },
      data: s.nodes.map((n, i) => ({ name: n, itemStyle: { color: colors[i % colors.length] } })),
      links: s.links.map(l => ({
        source: s.nodes[l.source], target: s.nodes[l.target], value: l.value,
      })),
      lineStyle: { color: 'gradient', opacity: 0.4 },
      label: { color: '#7a9bbf', fontSize: 11 },
      nodeWidth: 16,
      nodeGap: 12,
    }],
  }
})

function gaugeOpt(val, name, color) {
  return {
    backgroundColor: 'transparent',
    series: [{
      type: 'gauge',
      startAngle: 180, endAngle: 0,
      min: 0, max: 1,
      radius: '90%', center: ['50%', '75%'],
      pointer: { show: false },
      progress: { show: true, width: 8, itemStyle: { color } },
      axisLine: { lineStyle: { width: 8, color: [[1, '#1e2d42']] } },
      axisTick: { show: false }, splitLine: { show: false }, axisLabel: { show: false },
      detail: {
        valueAnimation: true,
        formatter: v => `${(v*100).toFixed(1)}%`,
        color, fontSize: 13, fontWeight: 700, fontFamily: 'monospace',
        offsetCenter: [0, '-10%'],
      },
      title: { offsetCenter: [0, '20%'], color: 'var(--text-muted)', fontSize: 10 },
      data: [{ value: val, name }],
    }],
  }
}

async function selectCase(id) {
  stopPlay()
  currentStep.value = 0
  const res = await axios.get(`/api/case-studies/${id}`)
  activeCase.value = res.data
}

function nextStep() {
  if (currentStep.value < activeCase.value.steps.length - 1) currentStep.value++
  else stopPlay()
}
function prevStep() { if (currentStep.value > 0) currentStep.value-- }
function resetPlay() { stopPlay(); currentStep.value = 0 }

function togglePlay() {
  if (playing.value) { stopPlay(); return }
  playing.value = true
  playTimer = setInterval(() => {
    if (currentStep.value >= activeCase.value.steps.length - 1) { stopPlay(); return }
    currentStep.value++
  }, 1800)
}
function stopPlay() {
  playing.value = false
  if (playTimer) { clearInterval(playTimer); playTimer = null }
}

function onProgressClick(e) {
  const rect = e.currentTarget.getBoundingClientRect()
  const pct = (e.clientX - rect.left) / rect.width
  currentStep.value = Math.round(pct * (activeCase.value.steps.length - 1))
}

onMounted(async () => {
  const res = await axios.get('/api/case-studies')
  caseList.value = res.data
  if (res.data.length > 0) selectCase(res.data[0].id)
})
onUnmounted(stopPlay)
</script>

<style scoped>
.case-page { display: flex; flex-direction: column; gap: 12px; padding-bottom: 16px; }
.case-header {
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
  padding: 12px 16px; background: var(--bg-card);
  border: 1px solid var(--border); border-radius: var(--radius-md); box-shadow: var(--shadow-sm);
}
.case-tab {
  display: flex; align-items: center; gap: 6px;
  padding: 5px 14px; border-radius: var(--radius-sm); border: 1px solid var(--border);
  background: var(--bg-surface); color: var(--text-secondary); font-size: 12px;
  cursor: pointer; transition: all 0.15s;
}
.case-tab:hover { border-color: var(--border-light); color: var(--text-primary); }
.case-tab.active { border-color: var(--accent-blue); background: rgba(59,130,246,0.1); color: var(--accent-blue); }
.severity-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.empty-state {
  padding: 80px 0; text-align: center;
  background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md);
}
.metrics-row {
  display: flex; gap: 10px; flex-wrap: wrap;
}
.metric-card {
  background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius-md);
  padding: 12px 16px; display: flex; flex-direction: column; justify-content: center;
  min-width: 100px; box-shadow: var(--shadow-sm);
}
.main-row { display: flex; gap: 12px; align-items: flex-start; }
.card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 14px 16px; box-shadow: var(--shadow-sm);
}
.card-title {
  color: var(--text-secondary); font-size: 11px; font-weight: 600;
  letter-spacing: 0.5px; text-transform: uppercase; margin-bottom: 10px;
}
.timeline-card { width: 420px; flex-shrink: 0; }

/* 进度条 */
.progress-bar {
  position: relative; height: 4px; background: var(--bg-surface);
  border-radius: 2px; margin-bottom: 14px; cursor: pointer;
}
.progress-fill { height: 100%; background: var(--accent-blue); border-radius: 2px; transition: width 0.3s; }
.progress-thumb {
  position: absolute; top: 50%; transform: translate(-50%, -50%);
  width: 10px; height: 10px; border-radius: 50%; background: var(--accent-blue);
  border: 2px solid var(--bg-card); transition: left 0.3s;
}

/* 控制按钮 */
.ctrl-btn {
  width: 26px; height: 26px; border-radius: 50%; border: 1px solid var(--border);
  background: var(--bg-surface); color: var(--text-secondary); font-size: 13px;
  cursor: pointer; display: flex; align-items: center; justify-content: center;
  transition: all 0.15s;
}
.ctrl-btn:hover:not(:disabled) { border-color: var(--accent-blue); color: var(--accent-blue); }
.ctrl-btn:disabled { opacity: 0.3; cursor: not-allowed; }
.play-btn { background: rgba(59,130,246,0.1); border-color: var(--accent-blue); color: var(--accent-blue); }

/* 步骤列表 */
.steps-list { display: flex; flex-direction: column; max-height: 420px; overflow-y: auto; }
.step-item {
  display: flex; gap: 10px; padding: 8px 6px; border-radius: var(--radius-sm);
  cursor: pointer; transition: background 0.15s; position: relative;
}
.step-item:hover { background: var(--bg-hover); }
.step-item.active { background: rgba(59,130,246,0.06); }
.step-item.past .step-body { opacity: 0.6; }
.step-left { display: flex; flex-direction: column; align-items: center; width: 12px; flex-shrink: 0; padding-top: 3px; }
.step-dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; transition: all 0.3s; }
.step-line { width: 2px; flex: 1; min-height: 12px; margin-top: 3px; transition: background 0.3s; }
.step-body { flex: 1; min-width: 0; padding-bottom: 8px; }
.step-time { color: var(--text-muted); font-size: 10px; font-family: var(--font-mono); }
.tactic-badge {
  background: rgba(139,92,246,0.12); color: #a78bfa;
  font-size: 10px; padding: 1px 6px; border-radius: 10px; white-space: nowrap;
}
.step-desc { color: var(--text-muted); font-size: 11px; margin-top: 4px; line-height: 1.5; }
.node-chip {
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-primary); font-size: 10px; font-family: var(--font-mono);
  padding: 1px 7px; border-radius: 4px;
}
.node-chip-lg {
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-primary); font-size: 11px; font-family: var(--font-mono);
  padding: 3px 10px; border-radius: 5px;
}
.edge-chip {
  background: rgba(239,68,68,0.1); border: 1px solid rgba(239,68,68,0.3);
  color: #ef4444; font-size: 10px; padding: 1px 7px; border-radius: 4px; font-weight: 600;
}
.risk-bar-bg { height: 6px; background: var(--bg-surface); border-radius: 3px; overflow: hidden; }
.risk-bar-fill { height: 100%; border-radius: 3px; transition: width 0.8s ease; }
.step-detail-card { flex: 1; }
.detect-grid { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px; }
.detect-item { background: var(--bg-surface); border: 1px solid var(--border); border-radius: var(--radius-sm); }
</style>
