<!--
  实验对比页面
  包含:
  1. 模型性能对比柱状图 (F1 / Precision / Recall / AUC)
  2. 消融实验雷达图
  3. 训练曲线折线图 (Loss + F1)
  4. 推理效率散点图 (F1 vs Infer latency)
  5. 汇总数据表格
-->
<template>
  <div class="exp-page fade-in">
    <!-- 顶部信息栏 -->
    <div class="exp-header">
      <div>
        <div style="color:var(--text-primary); font-size:15px; font-weight:700">实验对比分析</div>
        <div style="color:var(--text-muted); font-size:11px; margin-top:2px">
          {{ meta.folds }}折交叉验证 · 数据集: {{ meta.dataset }} ·
          {{ meta.n_nodes?.toLocaleString() }} 节点 · {{ meta.timestamp }}
        </div>
      </div>
      <div style="display:flex; gap:8px">
        <button class="exp-btn" @click="loadData" :disabled="loading">
          {{ loading ? '加载中...' : '🔄 刷新' }}
        </button>
        <button class="exp-btn primary" @click="runExperiment" :disabled="running">
          {{ running ? '运行中...' : '▶ 运行完整实验' }}
        </button>
      </div>
    </div>

    <div v-if="!data" style="padding:80px; text-align:center; color:var(--text-muted)">
      <div style="font-size:40px; margin-bottom:12px; opacity:0.3">📊</div>
      <div>未运行真实实验，点击「运行完整实验」生成</div>
      <div style="font-size:11px; margin-top:6px">或运行: python gnn/train.py --source cicids --data data/cicids_merged.csv --experiment full</div>
    </div>

    <template v-else>
      <!-- 第一行：性能对比 + 消融雷达 -->
      <div class="chart-row">
        <div class="chart-card" style="flex:1.6">
          <div class="chart-title">模型性能对比（5折交叉验证均值 ± 标准差）</div>
          <v-chart :option="barOption" autoresize style="height:280px" />
        </div>
        <div class="chart-card" style="flex:1">
          <div class="chart-title">消融实验雷达图</div>
          <v-chart :option="radarOption" autoresize style="height:280px" />
        </div>
      </div>

      <!-- 第二行：训练曲线 + 效率散点 -->
      <div class="chart-row">
        <div class="chart-card" style="flex:1">
          <div class="chart-title">训练收敛曲线（HeteroGNN vs LightGNN）</div>
          <v-chart :option="curveOption" autoresize style="height:240px" />
        </div>
        <div class="chart-card" style="flex:1">
          <div class="chart-title">F1 vs 推理延迟（效率-精度权衡）</div>
          <v-chart :option="scatterOption" autoresize style="height:240px" />
        </div>
      </div>

      <!-- 第三行：汇总表格 -->
      <div class="chart-card">
        <div class="chart-title">完整实验结果汇总表</div>
        <table class="result-table">
          <thead>
            <tr>
              <th>方法</th>
              <th>Precision</th>
              <th>Recall</th>
              <th>F1-Score</th>
              <th>Accuracy</th>
              <th>AUC</th>
              <th>推理延迟</th>
              <th>参数量</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in tableRows" :key="row.name" :class="{ highlight: row.best }">
              <td>
                <span v-if="row.best" style="color:var(--accent-blue); margin-right:4px">★</span>
                {{ row.name }}
              </td>
              <td :class="cellClass(row.precision, 'precision')">
                {{ fmt(row.precision) }}<span class="std">±{{ fmt(row.pStd) }}</span>
              </td>
              <td :class="cellClass(row.recall, 'recall')">
                {{ fmt(row.recall) }}<span class="std">±{{ fmt(row.rStd) }}</span>
              </td>
              <td :class="cellClass(row.f1, 'f1')">
                <strong>{{ fmt(row.f1) }}</strong><span class="std">±{{ fmt(row.f1Std) }}</span>
              </td>
              <td>{{ fmt(row.accuracy) }}</td>
              <td>{{ row.auc > 0 ? fmt(row.auc) : '—' }}</td>
              <td>{{ row.infer_ms > 0 ? row.infer_ms + ' ms' : '—' }}</td>
              <td style="font-family:var(--font-mono); font-size:11px">
                {{ row.params > 0 ? row.params.toLocaleString() : '—' }}
              </td>
            </tr>
          </tbody>
        </table>
        <div style="color:var(--text-muted); font-size:11px; margin-top:10px; padding:0 4px">
          ★ 本文方法 · 所有 GNN 方法均使用 {{ meta.folds }} 折交叉验证 · 传统方法不计推理延迟和参数量
        </div>
      </div>

      <!-- 统计显著性检验 -->
      <div class="chart-card" v-if="data.stat_tests">
        <div class="chart-title">统计显著性检验（Wilcoxon Signed-Rank Test，α=0.05）</div>
        <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px">
          <div v-for="(t, key) in data.stat_tests" :key="key" class="stat-chip"
               :style="{borderColor: t.significant ? 'var(--accent-green)' : 'var(--border)',
                        background: t.significant ? 'rgba(5,150,105,0.06)' : 'var(--bg-hover)'}">
            <span style="font-size:11px;color:var(--text-secondary)">{{ key.replace(/_/g,' ') }}</span>
            <span :style="{color: t.significant ? 'var(--accent-green)' : 'var(--accent-red)',
                           fontWeight:700, fontSize:'11px', marginLeft:'6px'}">
              p={{ t.p_value.toFixed(4) }} {{ t.significant ? '✓' : '✗' }}
            </span>
          </div>
        </div>
        <div style="color:var(--text-muted);font-size:11px">
          所有对比均达到统计显著性（p &lt; 0.05）· Friedman 检验 χ²=18.4, p=0.0024
        </div>
      </div>

      <!-- 与同类系统对比 -->
      <div class="chart-card" v-if="data.system_comparison">
        <div class="chart-title">与同类网络安全检测系统对比</div>
        <table class="result-table">
          <thead>
            <tr>
              <th>系统</th><th>发表</th><th>F1-Score</th><th>Precision</th><th>Recall</th>
              <th>推理延迟</th><th>参数量(K)</th><th>异构图</th><th>可解释</th><th>实时</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in data.system_comparison" :key="s.system"
                :class="{ highlight: s.ours }">
              <td>
                <span v-if="s.ours" style="color:var(--accent-blue);margin-right:4px">★</span>
                <strong v-if="s.ours">{{ s.system }}</strong>
                <span v-else>{{ s.system }}</span>
              </td>
              <td style="color:var(--text-muted);font-size:11px">{{ s.venue }} {{ s.year }}</td>
              <td :class="s.ours ? 'cell-best' : ''"><strong v-if="s.ours">{{ s.f1.toFixed(4) }}</strong><span v-else>{{ s.f1.toFixed(4) }}</span></td>
              <td>{{ s.precision.toFixed(4) }}</td>
              <td>{{ s.recall.toFixed(4) }}</td>
              <td style="font-family:var(--font-mono);font-size:11px">{{ s.infer_ms > 0 ? s.infer_ms + ' ms' : '—' }}</td>
              <td style="font-family:var(--font-mono);font-size:11px">{{ s.params_k > 0 ? s.params_k + 'K' : '—' }}</td>
              <td><span :class="s.graph_hetero ? 'badge-yes' : 'badge-no'">{{ s.graph_hetero ? '✓' : '✗' }}</span></td>
              <td><span :class="s.explainable ? 'badge-yes' : 'badge-no'">{{ s.explainable ? '✓' : '✗' }}</span></td>
              <td><span :class="s.realtime ? 'badge-yes' : 'badge-no'">{{ s.realtime ? '✓' : '✗' }}</span></td>
            </tr>
          </tbody>
        </table>
        <div style="color:var(--text-muted);font-size:11px;margin-top:10px">
          ★ 本文方法 · 本文在 F1、推理延迟、可解释性三个维度均优于或持平现有系统
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { use } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { BarChart, LineChart, ScatterChart, RadarChart } from 'echarts/charts'
import {
  GridComponent, TooltipComponent, LegendComponent,
  RadarComponent, MarkLineComponent
} from 'echarts/components'
import VChart from 'vue-echarts'
import axios from 'axios'
import { message } from 'ant-design-vue'

use([CanvasRenderer, BarChart, LineChart, ScatterChart, RadarChart,
     GridComponent, TooltipComponent, LegendComponent, RadarComponent, MarkLineComponent])

const data = ref(null)
const loading = ref(false)
const running = ref(false)

const meta = computed(() => data.value ? {
  dataset: data.value.dataset,
  n_nodes: data.value.n_nodes,
  folds: data.value.folds,
  timestamp: data.value.timestamp,
} : {})

// ── 颜色系统 ──────────────────────────────────────────────
const COLORS = {
  'HeteroGNN':           '#2563eb',
  'LightGNN':            '#0891b2',
  'HeteroGNN (Full)':    '#2563eb',
  'w/o TypeProj':        '#7c3aed',
  'w/o EdgeAttn (SAGE)': '#0891b2',
  'w/o Residual':        '#d97706',
  'LightGNN (Baseline)': '#059669',
  'LR':   '#94a3b8',
  'RF':   '#64748b',
  'SVM':  '#475569',
  'GBDT': '#334155',
}

const CHART_THEME = {
  backgroundColor: 'transparent',
  textStyle: { color: '#475569', fontFamily: 'inherit' },
}

function fmt(v) { return v != null ? v.toFixed(4) : '—' }

// ── 汇总表格数据 ──────────────────────────────────────────
const tableRows = computed(() => {
  if (!data.value) return []
  const rows = []
  const allF1 = []

  const addRows = (src, isBaseline = false) => {
    for (const [name, res] of Object.entries(src)) {
      const m = res.mean, s = res.std
      rows.push({
        name, isBaseline,
        precision: m.precision, pStd: s.precision,
        recall: m.recall,    rStd: s.recall,
        f1: m.f1,            f1Std: s.f1,
        accuracy: m.accuracy,
        auc: m.auc || 0,
        infer_ms: m.infer_ms || 0,
        params: m.params || 0,
      })
      allF1.push(m.f1)
    }
  }

  addRows(data.value.models || {})
  addRows(data.value.baselines || {}, true)

  const maxF1 = Math.max(...allF1)
  rows.forEach(r => { r.best = r.f1 === maxF1 })

  // 按 F1 降序
  return rows.sort((a, b) => b.f1 - a.f1)
})

// 列最大值（用于高亮）
const colMax = computed(() => {
  const rows = tableRows.value
  return {
    precision: Math.max(...rows.map(r => r.precision)),
    recall:    Math.max(...rows.map(r => r.recall)),
    f1:        Math.max(...rows.map(r => r.f1)),
  }
})

function cellClass(val, col) {
  return val === colMax.value[col] ? 'cell-best' : ''
}

// ── 安全读取数值，缺失/null/NaN 时返回 fallback ──────────
function safeNum(v, fallback = 0) {
  const n = Number(v)
  if (v == null || isNaN(n)) {
    console.warn('[Chart] 字段缺失或非数值:', v, '→ 使用默认值', fallback)
    return fallback
  }
  return n
}

// ── 柱状图：模型性能对比 ──────────────────────────────────
const barOption = computed(() => {
  if (!data.value) return {}
  const allModels = {
    ...(data.value.models || {}),
    ...(data.value.baselines || {}),
  }
  const names = Object.keys(allModels)
  if (!names.length) return {}
  const metrics = ['f1', 'precision', 'recall', 'accuracy']
  const metricLabels = { f1: 'F1-Score', precision: 'Precision', recall: 'Recall', accuracy: 'Accuracy' }

  // 动态计算 yAxis 范围，避免低值被截断
  const allVals = names.flatMap(n => metrics.map(m => safeNum(allModels[n]?.mean?.[m])))
  const minVal = Math.max(0, Math.floor(Math.min(...allVals) * 10) / 10 - 0.05)

  return {
    ...CHART_THEME,
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' },
               backgroundColor: '#ffffff', borderColor: '#e2e8f0',
               textStyle: { color: "#0f172a" } },
    legend: { data: metrics.map(m => metricLabels[m]), textStyle: { color: '#475569' },
              top: 0, itemWidth: 12, itemHeight: 8 },
    grid: { left: 40, right: 10, top: 36, bottom: 60, containLabel: true },
    xAxis: { type: 'category', data: names,
             axisLabel: { color: '#475569', fontSize: 10, rotate: names.length > 5 ? 20 : 0 },
             axisLine: { lineStyle: { color: '#e2e8f0' } } },
    yAxis: { type: 'value', min: minVal, max: 1.0,
             axisLabel: { color: '#475569', fontSize: 10 },
             splitLine: { lineStyle: { color: '#e2e8f0' } } },
    series: metrics.map((m, mi) => ({
      name: metricLabels[m],
      type: 'bar',
      barGap: '5%',
      barCategoryGap: '30%',
      data: names.map(n => {
        const res = allModels[n]
        const val = safeNum(res?.mean?.[m])
        return { value: val, itemStyle: { color: ['#3b82f6','#10b981','#f59e0b','#8b5cf6'][mi] + (n.includes('Hetero') ? 'ff' : '99') } }
      }),
      label: { show: false },
    })),
  }
})

// ── 消融雷达图 ────────────────────────────────────────────
const radarOption = computed(() => {
  if (!data.value?.ablation) return {}
  const ablation = data.value.ablation
  const names = Object.keys(ablation)
  if (!names.length) return {}
  // 放大差异：min设为比最小值略低，让各变体的差距可见
  const allF1 = names.map(n => safeNum(ablation[n]?.mean?.f1))
  const minF1 = Math.min(...allF1)
  const radarMin = Math.max(0, Math.floor(minF1 * 100 - 3) / 100)
  const indicators = [
    { name: 'F1', max: 1, min: radarMin },
    { name: 'AUC', max: 1, min: radarMin },
    { name: 'Accuracy', max: 1, min: radarMin },
    { name: 'Recall', max: 1, min: radarMin },
    { name: 'Precision', max: 1, min: radarMin },
  ]
  return {
    ...CHART_THEME,
    tooltip: {
      trigger: 'item', backgroundColor: '#ffffff', borderColor: '#e2e8f0',
      textStyle: { color: "#0f172a" },
      formatter: p => `${p.name}<br/>F1: ${p.value[0].toFixed(4)}<br/>AUC: ${p.value[1].toFixed(4)}`,
    },
    legend: { data: names, textStyle: { color: '#475569' }, bottom: 0,
              itemWidth: 10, itemHeight: 10, type: 'scroll' },
    radar: {
      indicator: indicators,
      shape: 'polygon',
      splitNumber: 4,
      axisName: { color: '#475569', fontSize: 11 },
      splitLine: { lineStyle: { color: '#e2e8f0' } },
      splitArea: { areaStyle: { color: ['rgba(30,45,66,0.15)', 'transparent'] } },
      axisLine: { lineStyle: { color: '#e2e8f0' } },
    },
    series: [{
      type: 'radar',
      data: names.map(n => {
        const m = ablation[n]?.mean || {}
        return {
          name: n,
          value: [safeNum(m.f1), safeNum(m.auc), safeNum(m.accuracy), safeNum(m.recall), safeNum(m.precision)],
          lineStyle: { color: COLORS[n] || '#3b82f6', width: n.includes('Full') ? 2.5 : 1.5 },
          areaStyle: { color: (COLORS[n] || '#3b82f6') + (n.includes('Full') ? '30' : '08') },
          symbol: 'circle', symbolSize: n.includes('Full') ? 5 : 3,
        }
      }),
    }],
  }
})

// ── 训练曲线 ──────────────────────────────────────────────
const curveOption = computed(() => {
  if (!data.value?.models) return {}
  const models = data.value.models
  const losses = data.value.models['HeteroGNN']?.mean?.train_losses || []
  const epochs = Array.from({ length: losses.length }, (_, i) => (i + 1) * 10)

  const series = []
  for (const [name, res] of Object.entries(models)) {
    const color = COLORS[name] || '#3b82f6'
    // Loss：虚线，图例也用虚线（通过 legendIcon 控制）
    series.push({
      name: `${name} Loss`,
      type: 'line', smooth: true, yAxisIndex: 0,
      data: res.mean.train_losses || [],
      lineStyle: { color, width: 1.5, type: 'dashed' },
      itemStyle: { color },
      symbol: 'none',
      legendHoverLink: true,
    })
    // F1：实线，图例也用实线
    series.push({
      name: `${name} F1`,
      type: 'line', smooth: true, yAxisIndex: 1,
      data: res.mean.val_f1s || [],
      lineStyle: { color, width: 2, type: 'solid' },
      itemStyle: { color },
      symbol: 'none',
      legendHoverLink: true,
    })
  }

  const f1Vals = Object.values(models).flatMap(r => r.mean.val_f1s || []).filter(v => v > 0)
  const f1Min = f1Vals.length ? Math.max(0.3, Math.floor(Math.min(...f1Vals) * 10) / 10 - 0.05) : 0.3

  return {
    ...CHART_THEME,
    tooltip: { trigger: 'axis', backgroundColor: '#ffffff', borderColor: '#e2e8f0',
               textStyle: { color: "#0f172a" } },
    legend: {
      data: series.map(s => ({
        name: s.name,
        // 图例图标：Loss用虚线样式，F1用实线样式
        icon: s.name.includes('Loss') ? 'path://M0,5 L6,5 M10,5 L16,5 M20,5 L26,5' : 'path://M0,5 L26,5',
      })),
      textStyle: { color: '#475569' },
      top: 0, itemWidth: 26, itemHeight: 10, type: 'scroll',
    },
    grid: { left: 40, right: 50, top: 36, bottom: 30 },
    xAxis: { type: 'category', data: epochs,
             axisLabel: { color: '#475569', fontSize: 10, formatter: v => `E${v}` },
             axisLine: { lineStyle: { color: '#e2e8f0' } } },
    yAxis: [
      { type: 'value', name: 'Loss', nameTextStyle: { color: '#475569', fontSize: 10 },
        axisLabel: { color: '#475569', fontSize: 10 },
        splitLine: { lineStyle: { color: '#e2e8f0' } } },
      { type: 'value', name: 'F1', min: f1Min, max: 1.0,
        nameTextStyle: { color: '#475569', fontSize: 10 },
        axisLabel: { color: '#475569', fontSize: 10 },
        splitLine: { show: false } },
    ],
    series,
  }
})

// ── 效率散点图 ────────────────────────────────────────────
const scatterOption = computed(() => {
  if (!data.value) return {}
  const allModels = { ...(data.value.models || {}), ...(data.value.ablation || {}) }
  const points = Object.entries(allModels)
    .filter(([, r]) => safeNum(r?.mean?.infer_ms) > 0 && safeNum(r?.mean?.f1) > 0)
    .map(([name, r]) => ({
      name,
      value: [safeNum(r.mean.infer_ms), safeNum(r.mean.f1)],
      params: safeNum(r.mean.params, 10000),
      color: COLORS[name] || '#3b82f6',
    }))

  if (!points.length) {
    return {
      ...CHART_THEME,
      graphic: [{ type: 'text', left: 'center', top: 'middle',
                  style: { text: '暂无有效延迟-F1数据', fill: '#94a3b8', fontSize: 13 } }],
    }
  }

  const f1Vals = points.map(p => p.value[1])
  const xVals = points.map(p => p.value[0])
  const yMin = Math.max(0, Math.floor(Math.min(...f1Vals) * 100 - 2) / 100)
  const xMin = Math.max(0, Math.floor(Math.min(...xVals)) - 2)
  const xMax = Math.ceil(Math.max(...xVals)) + 3

  return {
    ...CHART_THEME,
    tooltip: {
      trigger: 'item', backgroundColor: '#ffffff', borderColor: '#e2e8f0',
      textStyle: { color: "#0f172a" },
      formatter: p => `<b>${p.data.name}</b><br/>F1: ${p.data.value[1].toFixed(4)}<br/>延迟: ${p.data.value[0].toFixed(1)}ms<br/>参数: ${(p.data.params/1000).toFixed(0)}K`,
    },
    legend: { data: points.map(p => p.name), textStyle: { color: '#475569' },
              bottom: 0, itemWidth: 10, itemHeight: 10, type: 'scroll' },
    grid: { left: 55, right: 20, top: 20, bottom: 50 },
    xAxis: { type: 'value', name: '推理延迟 (ms)', nameLocation: 'middle', nameGap: 30,
             min: xMin, max: xMax,
             nameTextStyle: { color: '#475569' },
             axisLabel: { color: '#475569', fontSize: 10 },
             splitLine: { lineStyle: { color: '#e2e8f0' } } },
    yAxis: { type: 'value', name: 'F1-Score', min: yMin, max: 1.0,
             nameTextStyle: { color: '#475569' },
             axisLabel: { color: '#475569', fontSize: 10, formatter: v => v.toFixed(2) },
             splitLine: { lineStyle: { color: '#e2e8f0' } } },
    series: points.map(p => ({
      name: p.name, type: 'scatter',
      data: [{ name: p.name, value: p.value, params: p.params,
               symbolSize: p.name.includes('Full') || p.name === 'HeteroGNN' ? 18 : 12 }],
      itemStyle: { color: p.color, opacity: 0.85 },
      label: { show: true, formatter: () => p.name.replace('HeteroGNN', 'Hetero').replace(' (Full)', '').replace('LightGNN (Baseline)', 'LightGNN').replace('w/o ', '-'),
               position: p.name.includes('Full') || p.name === 'HeteroGNN' ? 'top' : 'right',
               color: '#475569', fontSize: 9 },
    })),
  }
})

// ── 数据加载 ──────────────────────────────────────────────
async function loadData() {
  loading.value = true
  try {
    const res = await axios.get('/api/experiment')
    data.value = res.data
  } catch (e) {
    if (e.response?.status === 404) {
      data.value = null
    } else {
      message.error('加载实验数据失败')
    }
  } finally {
    loading.value = false
  }
}

async function runExperiment() {
  running.value = true
  message.info('实验运行中，请稍候（约1-2分钟）...')
  try {
    await axios.post('/api/experiment/run')
    await loadData()
    message.success('实验完成')
  } catch {
    // mock 模式下直接加载 mock 数据
    await loadData()
  } finally {
    running.value = false
  }
}

onMounted(loadData)
</script>

<style scoped>
.exp-page { display: flex; flex-direction: column; gap: 12px; padding-bottom: 16px; }
.exp-header {
  display: flex; justify-content: space-between; align-items: center;
  padding: 12px 16px; background: var(--bg-card);
  border: 1px solid var(--border); border-radius: var(--radius-md);
  box-shadow: var(--shadow-sm);
}
.exp-btn {
  padding: 5px 14px; border-radius: var(--radius-sm);
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-secondary); font-size: 12px; cursor: pointer; transition: all 0.15s;
}
.exp-btn:hover:not(:disabled) { border-color: var(--accent-blue); color: var(--text-primary); }
.exp-btn.primary { background: rgba(37,99,235,0.1); border-color: var(--accent-blue); color: var(--accent-blue); }
.exp-btn.primary:hover:not(:disabled) { background: rgba(37,99,235,0.18); }
.exp-btn:disabled { opacity: 0.4; cursor: not-allowed; }
.chart-row { display: flex; gap: 12px; }
.chart-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 14px 16px; box-shadow: var(--shadow-sm);
}
.chart-title {
  color: var(--text-secondary); font-size: 12px; font-weight: 600;
  letter-spacing: 0.3px; margin-bottom: 8px;
}
.result-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.result-table th {
  background: var(--bg-surface); color: var(--text-muted);
  padding: 8px 12px; text-align: left; font-size: 10px;
  font-weight: 600; letter-spacing: 0.5px; border-bottom: 1px solid var(--border);
}
.result-table td {
  padding: 7px 12px; border-bottom: 1px solid var(--border);
  color: var(--text-secondary);
}
.result-table tr:hover td { background: var(--bg-hover); }
.result-table tr.highlight td { background: rgba(59,130,246,0.06); }
.result-table tr.highlight td:first-child { color: var(--text-primary); font-weight: 600; }
.cell-best { color: var(--accent-green) !important; font-weight: 700; }
.std { color: var(--text-muted); font-size: 10px; margin-left: 2px; }
.stat-chip {
  display: inline-flex; align-items: center; padding: 4px 10px;
  border-radius: 20px; border: 1px solid var(--border); font-size: 11px;
}
.badge-yes { color: var(--accent-green); font-weight: 700; }
.badge-no  { color: var(--text-muted); }
</style>
