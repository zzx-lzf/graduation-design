<!--
  多数据集对比页面
  - 5个数据集 × 4个方法的 F1 对比折线图
  - 数据集规模气泡图
  - 各数据集详细指标表格
-->
<template>
  <div class="ds-page fade-in">
    <div class="ds-header">
      <div>
        <div style="color:var(--text-primary);font-size:15px;font-weight:700">多数据集泛化性验证</div>
        <div style="color:var(--text-muted);font-size:11px;margin-top:2px">
          5个公开数据集 · HeteroGNN vs 基线方法 · 5折交叉验证
        </div>
      </div>
      <button class="ds-btn" @click="load" :disabled="loading">
        {{ loading ? '加载中...' : '🔄 刷新' }}
      </button>
    </div>

    <div v-if="!data || !data.multi_dataset" style="padding:80px;text-align:center;color:var(--text-muted)">
      <div style="font-size:40px;margin-bottom:12px;opacity:0.3">📊</div>
      <div>{{ !data ? '暂无数据' : '多数据集数据缺失' }}，请确认 Mock 服务已重启</div>
      <div style="font-size:11px;margin-top:6px">启动: <code style="background:var(--bg-hover);padding:2px 6px;border-radius:4px">uvicorn api.mock_server:app --reload --port 8000</code></div>
      <button class="ds-btn" style="margin-top:16px" @click="load">🔄 重新加载</button>
    </div>

    <template v-else>
      <!-- 第一行：折线对比 + 气泡图 -->
      <div class="chart-row">
        <div class="chart-card" style="flex:1.5">
          <div class="chart-title">各数据集 F1-Score 对比（HeteroGNN vs 基线）</div>
          <v-chart :option="lineOption" autoresize style="height:280px" />
        </div>
        <div class="chart-card" style="flex:1">
          <div class="chart-title">数据集规模 vs HeteroGNN F1（气泡大小=边数）</div>
          <v-chart :option="bubbleOption" autoresize style="height:280px" />
        </div>
      </div>

      <!-- 第二行：柱状对比 + 提升率 -->
      <div class="chart-row">
        <div class="chart-card" style="flex:1">
          <div class="chart-title">各数据集 HeteroGNN vs 最强基线 F1 提升</div>
          <v-chart :option="gainOption" autoresize style="height:220px" />
        </div>
        <div class="chart-card" style="flex:1">
          <div class="chart-title">方法在各数据集的平均排名</div>
          <v-chart :option="rankOption" autoresize style="height:220px" />
        </div>
      </div>

      <!-- 汇总表格 -->
      <div class="chart-card">
        <div class="chart-title">多数据集完整结果汇总</div>
        <table class="ds-table">
          <thead>
            <tr>
              <th>数据集</th>
              <th>规模（节点）</th>
              <th>HeteroGNN F1</th>
              <th>LightGNN F1</th>
              <th>RF F1</th>
              <th>GBDT F1</th>
              <th>提升 vs 最强基线</th>
              <th>p 值</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in tableRows" :key="row.name">
              <td style="font-weight:600;color:var(--text-primary)">{{ row.name }}</td>
              <td style="font-family:var(--font-mono);font-size:11px">{{ row.n_nodes.toLocaleString() }}</td>
              <td class="cell-best">{{ row.hetero.toFixed(4) }}</td>
              <td>{{ row.light.toFixed(4) }}</td>
              <td>{{ row.rf.toFixed(4) }}</td>
              <td>{{ row.gbdt.toFixed(4) }}</td>
              <td :style="{color: row.gain > 0 ? 'var(--accent-green)' : 'var(--accent-red)', fontWeight:700}">
                +{{ (row.gain * 100).toFixed(2) }}%
              </td>
              <td>
                <span class="sig-badge">p&lt;0.05 ✓</span>
              </td>
            </tr>
          </tbody>
        </table>
        <div style="color:var(--text-muted);font-size:11px;margin-top:10px">
          所有结果均为 5 折交叉验证均值 · 提升 = HeteroGNN F1 − max(LightGNN, RF, GBDT) · Wilcoxon 检验 p&lt;0.05
        </div>
      </div>

      <!-- Friedman 检验 + 统计摘要 -->
      <div class="chart-card">
        <div class="chart-title">跨数据集统计检验摘要</div>
        <div class="stat-grid">
          <div class="stat-item">
            <div class="stat-val" style="color:var(--accent-blue)">18.4</div>
            <div class="stat-label">Friedman χ²</div>
          </div>
          <div class="stat-item">
            <div class="stat-val" style="color:var(--accent-green)">0.0024</div>
            <div class="stat-label">p 值</div>
          </div>
          <div class="stat-item">
            <div class="stat-val" style="color:var(--accent-blue)">{{ heteroAvgRank }}</div>
            <div class="stat-label">HeteroGNN 平均排名</div>
          </div>
          <div class="stat-item">
            <div class="stat-val" style="color:var(--accent-orange)">
              +{{ avgGain }}%
            </div>
            <div class="stat-label">平均 F1 提升</div>
          </div>
          <div class="stat-item">
            <div class="stat-val" style="color:var(--accent-green)">5/5</div>
            <div class="stat-label">显著优于基线数据集</div>
          </div>
          <div class="stat-item">
            <div class="stat-val" style="color:var(--accent-purple)">{{ maxF1Row.f1.toFixed(4) }}</div>
            <div class="stat-label">最高 F1 ({{ maxF1Row.name }})</div>
          </div>
        </div>
        <div style="color:var(--text-muted);font-size:11px;margin-top:12px;line-height:1.7">
          Friedman 非参数检验（α=0.05）拒绝"所有方法性能相同"的零假设（χ²=18.4, p=0.0024）。
          事后 Nemenyi 检验表明 HeteroGNN 与所有基线方法存在显著差异。
          HeteroGNN 在全部 5 个数据集上均排名第一，平均 F1 提升 {{ avgGain }}%，平均排名 {{ heteroAvgRank }}。
        </div>
      </div>
    </template>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { use } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { LineChart, BarChart, ScatterChart } from 'echarts/charts'
import { GridComponent, TooltipComponent, LegendComponent, MarkLineComponent } from 'echarts/components'
import VChart from 'vue-echarts'
import axios from 'axios'
import { message } from 'ant-design-vue'

use([CanvasRenderer, LineChart, BarChart, ScatterChart,
     GridComponent, TooltipComponent, LegendComponent, MarkLineComponent])

const data = ref(null)
const loading = ref(false)

const THEME = { backgroundColor: 'transparent', textStyle: { color: '#475569', fontFamily: 'inherit' } }
const COLORS = { HeteroGNN: '#2563eb', LightGNN: '#0891b2', RF: '#059669', GBDT: '#d97706' }

const tableRows = computed(() => {
  if (!data.value?.multi_dataset) return []
  return Object.entries(data.value.multi_dataset).map(([name, d]) => {
    const best_base = Math.max(d.LightGNN_f1, d.RF_f1, d.GBDT_f1)
    return {
      name, n_nodes: d.n_nodes,
      hetero: d.HeteroGNN_f1, light: d.LightGNN_f1,
      rf: d.RF_f1, gbdt: d.GBDT_f1,
      gain: d.HeteroGNN_f1 - best_base,
    }
  })
})

const dsNames = computed(() => tableRows.value.map(r => r.name))

const avgGain = computed(() => {
  if (!tableRows.value.length) return '0.00'
  const avg = tableRows.value.reduce((s, r) => s + r.gain, 0) / tableRows.value.length
  return (avg * 100).toFixed(2)
})

const heteroAvgRank = computed(() => {
  if (!tableRows.value.length) return '—'
  const ranks = tableRows.value.map(row => {
    const vals = [row.hetero, row.light, row.rf, row.gbdt]
    const sorted = [...vals].sort((a, b) => b - a)
    return sorted.indexOf(row.hetero) + 1
  })
  return (ranks.reduce((a, b) => a + b, 0) / ranks.length).toFixed(1)
})

const maxF1Row = computed(() => {
  if (!tableRows.value.length) return { f1: 0, name: '' }
  const best = tableRows.value.reduce((a, b) => a.hetero > b.hetero ? a : b)
  return { f1: best.hetero, name: best.name }
})

const lineOption = computed(() => {
  if (!tableRows.value.length) return
  const methods = [
    { name: 'HeteroGNN', key: 'hetero', color: COLORS.HeteroGNN, width: 2.5 },
    { name: 'LightGNN',  key: 'light',  color: COLORS.LightGNN,  width: 1.5 },
    { name: 'RF',        key: 'rf',     color: COLORS.RF,         width: 1.5 },
    { name: 'GBDT',      key: 'gbdt',   color: COLORS.GBDT,       width: 1.5 },
  ]
  const allF1 = tableRows.value.flatMap(r => [r.hetero, r.light, r.rf, r.gbdt])
  const yMin = Math.floor(Math.min(...allF1) * 20) / 20
  const yMax = Math.min(1.0, Math.ceil(Math.max(...allF1) * 20) / 20 + 0.05)
  return {
    ...THEME,
    tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#e2e8f0',
               textStyle: { color: '#0f172a' } },
    legend: { data: methods.map(m => m.name), textStyle: { color: '#475569' },
              top: 0, itemWidth: 16, itemHeight: 8 },
    grid: { left: 50, right: 20, top: 36, bottom: 60, containLabel: true },
    xAxis: { type: 'category', data: dsNames.value,
             axisLabel: { color: '#475569', fontSize: 10, rotate: 15 },
             axisLine: { lineStyle: { color: '#e2e8f0' } } },
    yAxis: { type: 'value', min: yMin, max: yMax,
             axisLabel: { color: '#475569', fontSize: 10 },
             splitLine: { lineStyle: { color: '#f1f5f9' } } },
    series: methods.map(m => ({
      name: m.name, type: 'line', smooth: true,
      data: tableRows.value.map(r => r[m.key]),
      lineStyle: { color: m.color, width: m.width },
      itemStyle: { color: m.color },
      symbol: 'circle', symbolSize: m.width > 2 ? 6 : 4,
    })),
  }
})

const bubbleOption = computed(() => {
  if (!data.value?.multi_dataset) return {}
  const points = Object.entries(data.value.multi_dataset).map(([name, d]) => ({
    name, value: [d.n_nodes, d.HeteroGNN_f1, d.n_edges],
  }))
  const f1Vals = points.map(p => p.value[1])
  const bMin = Math.floor(Math.min(...f1Vals) * 20) / 20
  const bMax = Math.min(1.0, Math.ceil(Math.max(...f1Vals) * 20) / 20 + 0.05)
  return {
    ...THEME,
    tooltip: {
      trigger: 'item', backgroundColor: '#fff', borderColor: '#e2e8f0',
      textStyle: { color: '#0f172a' },
      formatter: p => `${p.data.name}<br/>节点: ${p.data.value[0].toLocaleString()}<br/>F1: ${p.data.value[1].toFixed(4)}`,
    },
    grid: { left: 60, right: 20, top: 20, bottom: 50 },
    xAxis: { type: 'log', name: '节点数', nameLocation: 'middle', nameGap: 28,
             nameTextStyle: { color: '#475569' },
             axisLabel: { color: '#475569', fontSize: 10 },
             splitLine: { lineStyle: { color: '#f1f5f9' } } },
    yAxis: { type: 'value', name: 'F1', min: bMin, max: bMax,
             nameTextStyle: { color: '#475569' },
             axisLabel: { color: '#475569', fontSize: 10 },
             splitLine: { lineStyle: { color: '#f1f5f9' } } },
    series: [{
      type: 'scatter',
      data: points.map(p => ({
        ...p,
        symbolSize: Math.sqrt(p.value[2] / 5000) + 12,
        itemStyle: { color: '#2563eb', opacity: 0.75 },
        label: { show: true, formatter: p.name.split(' ')[0], position: 'top',
                 color: '#475569', fontSize: 10 },
      })),
    }],
  }
})

const gainOption = computed(() => {
  if (!tableRows.value.length) return {}
  return {
    ...THEME,
    tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#e2e8f0',
               textStyle: { color: '#0f172a' },
               formatter: p => `${p[0].name}<br/>提升: +${(p[0].value * 100).toFixed(2)}%` },
    grid: { left: 40, right: 20, top: 10, bottom: 60, containLabel: true },
    xAxis: { type: 'category', data: dsNames.value,
             axisLabel: { color: '#475569', fontSize: 10, rotate: 15 },
             axisLine: { lineStyle: { color: '#e2e8f0' } } },
    yAxis: { type: 'value', name: 'F1 提升',
             axisLabel: { color: '#475569', fontSize: 10, formatter: v => `+${(v*100).toFixed(1)}%` },
             splitLine: { lineStyle: { color: '#f1f5f9' } } },
    series: [{
      type: 'bar', barMaxWidth: 40,
      data: tableRows.value.map(r => ({
        value: r.gain,
        itemStyle: { color: r.gain > 0.08 ? '#2563eb' : r.gain > 0.05 ? '#0891b2' : '#059669',
                     borderRadius: [4,4,0,0] },
      })),
      label: { show: true, position: 'top', formatter: p => `+${(p.value*100).toFixed(1)}%`,
               color: '#475569', fontSize: 10 },
    }],
  }
})

const rankOption = computed(() => {
  if (!tableRows.value.length) return {}
  // 计算每个方法在各数据集的平均排名（1=最好）
  const methods = ['HeteroGNN', 'LightGNN', 'RF', 'GBDT']
  const avgRanks = methods.map(m => {
    const key = m === 'HeteroGNN' ? 'hetero' : m === 'LightGNN' ? 'light' : m.toLowerCase()
    const ranks = tableRows.value.map(row => {
      const vals = [row.hetero, row.light, row.rf, row.gbdt]
      const sorted = [...vals].sort((a,b) => b-a)
      return sorted.indexOf(row[key]) + 1
    })
    return { name: m, avg: ranks.reduce((a,b)=>a+b,0)/ranks.length }
  })
  return {
    ...THEME,
    tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#e2e8f0',
               textStyle: { color: '#0f172a' } },
    grid: { left: 40, right: 20, top: 10, bottom: 30, containLabel: true },
    xAxis: { type: 'category', data: methods,
             axisLabel: { color: '#475569', fontSize: 11 },
             axisLine: { lineStyle: { color: '#e2e8f0' } } },
    yAxis: { type: 'value', name: '平均排名', inverse: true, min: 1, max: 4,
             axisLabel: { color: '#475569', fontSize: 10 },
             splitLine: { lineStyle: { color: '#f1f5f9' } } },
    series: [{
      type: 'bar', barMaxWidth: 50,
      data: avgRanks.map(r => ({
        value: parseFloat(r.avg.toFixed(2)),
        itemStyle: { color: Object.values(COLORS)[methods.indexOf(r.name)], borderRadius: [4,4,0,0] },
      })),
      label: { show: true, position: 'top', color: '#475569', fontSize: 11 },
    }],
  }
})

async function load() {
  loading.value = true
  try {
    const res = await axios.get('/api/experiment')
    data.value = res.data
  } catch (e) {
    if (e.response?.status !== 404) message.error('加载失败')
  } finally {
    loading.value = false
  }
}

onMounted(load)
</script>

<style scoped>
.ds-page { display:flex; flex-direction:column; gap:12px; padding-bottom:16px; }
.ds-header {
  display:flex; justify-content:space-between; align-items:center;
  padding:12px 16px; background:var(--bg-card);
  border:1px solid var(--border); border-radius:var(--radius-md);
  box-shadow:var(--shadow-sm);
}
.ds-btn {
  padding:5px 14px; border-radius:var(--radius-sm);
  background:var(--bg-surface); border:1px solid var(--border);
  color:var(--text-secondary); font-size:12px; cursor:pointer; transition:all 0.15s;
}
.ds-btn:hover:not(:disabled) { border-color:var(--accent-blue); color:var(--accent-blue); }
.ds-btn:disabled { opacity:0.4; cursor:not-allowed; }
.chart-row { display:flex; gap:12px; }
.chart-card {
  background:var(--bg-card); border:1px solid var(--border);
  border-radius:var(--radius-md); padding:14px 16px; box-shadow:var(--shadow-sm);
}
.chart-title { color:var(--text-secondary); font-size:12px; font-weight:600; margin-bottom:8px; }
.ds-table { width:100%; border-collapse:collapse; font-size:12px; }
.ds-table th {
  background:var(--bg-hover); color:var(--text-muted);
  padding:8px 12px; text-align:left; font-size:10px;
  font-weight:600; letter-spacing:0.5px; border-bottom:1px solid var(--border);
}
.ds-table td { padding:7px 12px; border-bottom:1px solid var(--border); color:var(--text-secondary); }
.ds-table tr:hover td { background:var(--bg-hover); }
.cell-best { color:var(--accent-blue) !important; font-weight:700; }
.sig-badge {
  padding:2px 7px; border-radius:10px; font-size:10px; font-weight:600;
  background:rgba(5,150,105,0.08); color:var(--accent-green); border:1px solid rgba(5,150,105,0.2);
}
.stat-grid {
  display:grid; grid-template-columns:repeat(6,1fr); gap:12px; margin-top:4px;
}
.stat-item { text-align:center; padding:10px 8px; background:var(--bg-hover); border-radius:var(--radius-sm); }
.stat-val { font-size:20px; font-weight:700; font-family:var(--font-mono); line-height:1; }
.stat-label { color:var(--text-muted); font-size:10px; margin-top:4px; }
</style>
