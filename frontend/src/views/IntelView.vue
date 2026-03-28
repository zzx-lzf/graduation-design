<template>
  <div class="intel-page fade-in">
    <!-- 顶部控制栏 -->
    <div class="intel-header">
      <div>
        <div style="color:var(--text-primary);font-size:15px;font-weight:700">威胁情报中心</div>
        <div style="color:var(--text-muted);font-size:11px;margin-top:2px">
          多源 IOC 聚合 · Feodo Tracker · URLhaus · ThreatFox · Emerging Threats · CINS Score
        </div>
      </div>
      <div style="display:flex;gap:8px;align-items:center">
        <span v-if="summary" style="color:var(--text-muted);font-size:11px">
          共 <span style="color:var(--accent-blue);font-weight:700">{{ summary.total }}</span> 条 IOC
          <span v-if="summary.last_update"> · 更新于 {{ fmtTime(summary.last_update) }}</span>
        </span>
        <button class="action-btn" @click="loadData" :disabled="loading">
          {{ loading ? '加载中...' : '🔄 刷新' }}
        </button>
        <button class="action-btn primary" @click="doRefresh" :disabled="refreshStatus.running">
          {{ refreshStatus.running ? '⏳ 拉取中...' : '🛰 拉取远程情报' }}
        </button>
        <button class="action-btn enrich-btn" @click="doEnrich">
          🔗 写入图谱
        </button>
      </div>
    </div>

    <!-- 情报源状态卡片 -->
    <div class="sources-row" v-if="summary">
      <div v-for="(src, sid) in summary.sources" :key="sid" class="source-card"
           :class="{online: src.stats.status === 'ok', offline: src.stats.status === 'failed'}">
        <div style="display:flex;align-items:center;gap:7px;margin-bottom:6px">
          <div class="status-dot" :style="{background: src.stats.status === 'ok' ? 'var(--accent-green)' :
                                            src.stats.status === 'failed' ? 'var(--accent-red)' : 'var(--text-muted)',
                                            boxShadow: src.stats.status === 'ok' ? '0 0 5px var(--accent-green)' : 'none'}" />
          <span style="color:var(--text-primary);font-size:12px;font-weight:600">{{ src.name }}</span>
        </div>
        <div style="color:var(--accent-blue);font-size:18px;font-weight:700;font-family:var(--font-mono)">
          {{ src.stats.count || 0 }}
        </div>
        <div style="color:var(--text-muted);font-size:10px;margin-top:2px">IOC 条目</div>
        <div style="color:var(--text-muted);font-size:10px;margin-top:4px;line-height:1.4">{{ src.description }}</div>
        <div v-if="src.stats.last_update" style="color:var(--text-muted);font-size:10px;margin-top:4px">
          {{ fmtTime(src.stats.last_update) }}
        </div>
      </div>
    </div>

    <!-- 统计图表行 -->
    <div class="chart-row" v-if="summary">
      <!-- 来源分布饼图 -->
      <div class="card" style="flex:1">
        <div class="card-title">IOC 来源分布</div>
        <v-chart :option="pieOption" autoresize style="height:220px" />
      </div>
      <!-- 类型分布 -->
      <div class="card" style="flex:1">
        <div class="card-title">IOC 类型分布</div>
        <v-chart :option="typeBarOption" autoresize style="height:220px" />
      </div>
      <!-- 标签 Top10 -->
      <div class="card" style="flex:1.2">
        <div class="card-title">威胁标签 Top 10</div>
        <v-chart :option="tagBarOption" autoresize style="height:220px" />
      </div>
    </div>

    <!-- IOC 查询 -->
    <div class="card">
      <div class="card-title" style="display:flex;justify-content:space-between;align-items:center">
        <span>IOC 快速查询</span>
        <div style="display:flex;gap:8px;align-items:center">
          <input v-model="searchQuery" class="search-input" placeholder="输入 IP 或域名查询..."
                 @keyup.enter="doSearch" />
          <button class="action-btn" @click="doSearch">查询</button>
        </div>
      </div>
      <div v-if="searchResult !== null" class="search-result"
           :class="{hit: searchResult.found, miss: !searchResult.found}">
        <template v-if="searchResult.found">
          <span class="result-badge danger">⚠ 命中黑名单</span>
          <span style="font-family:var(--font-mono);font-size:12px;color:var(--text-primary)">{{ searchResult.ioc }}</span>
          <span style="color:var(--text-muted);font-size:11px">来源: {{ searchResult.source }}</span>
          <span :style="{color:riskColor(searchResult.score),fontWeight:700,fontSize:'12px'}">
            风险: {{ (searchResult.score*100).toFixed(0) }}%
          </span>
          <span v-for="t in searchResult.tags" :key="t" class="tag-chip">{{ t }}</span>
        </template>
        <template v-else>
          <span class="result-badge safe">✓ 未命中黑名单</span>
          <span style="color:var(--text-muted);font-size:12px">{{ searchResult.ioc }} 未在情报库中发现</span>
        </template>
      </div>
    </div>

    <!-- IOC 列表 -->
    <div class="card">
      <div class="card-title" style="display:flex;justify-content:space-between;align-items:center">
        <span>高风险 IOC 列表（Top 50）</span>
        <div style="display:flex;gap:8px;align-items:center">
          <select v-model="filterType" class="filter-select">
            <option value="">全部类型</option>
            <option value="ip">IP 地址</option>
            <option value="domain">域名</option>
          </select>
          <select v-model="filterSource" class="filter-select">
            <option value="">全部来源</option>
            <option v-for="(_, sid) in (summary?.sources || {})" :key="sid" :value="sid">
              {{ summary.sources[sid].name }}
            </option>
          </select>
        </div>
      </div>
      <table class="ioc-table" v-if="filteredIocs.length">
        <thead>
          <tr>
            <th>IOC</th><th>类型</th><th>来源</th><th>标签</th><th>风险评分</th><th>添加时间</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="ioc in filteredIocs" :key="ioc.ioc">
            <td style="font-family:var(--font-mono);font-size:11px;color:var(--text-primary)">{{ ioc.ioc }}</td>
            <td>
              <span class="type-badge" :class="ioc.type">{{ ioc.type === 'ip' ? 'IP' : '域名' }}</span>
            </td>
            <td style="color:var(--text-muted);font-size:11px">{{ sourceLabel(ioc.source) }}</td>
            <td>
              <span v-for="t in ioc.tags" :key="t" class="tag-chip-sm">{{ t }}</span>
            </td>
            <td>
              <div style="display:flex;align-items:center;gap:6px">
                <div class="mini-bar-bg">
                  <div class="mini-bar-fill" :style="{width:(ioc.score*100)+'%', background:riskColor(ioc.score)}" />
                </div>
                <span :style="{color:riskColor(ioc.score),fontSize:'11px',fontWeight:700,fontFamily:'var(--font-mono)'}">
                  {{ (ioc.score*100).toFixed(0) }}%
                </span>
              </div>
            </td>
            <td style="color:var(--text-muted);font-size:10px">{{ fmtTime(ioc.added_at) }}</td>
          </tr>
        </tbody>
      </table>
      <div v-else style="padding:24px;text-align:center;color:var(--text-muted);font-size:12px">
        暂无数据
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { use } from 'echarts/core'
import { CanvasRenderer } from 'echarts/renderers'
import { PieChart, BarChart } from 'echarts/charts'
import { TooltipComponent, LegendComponent, GridComponent } from 'echarts/components'
import VChart from 'vue-echarts'
import axios from 'axios'
import { message } from 'ant-design-vue'

use([CanvasRenderer, PieChart, BarChart, TooltipComponent, LegendComponent, GridComponent])

const summary = ref(null)
const loading = ref(false)
const refreshStatus = ref({ running: false })
const searchQuery = ref('')
const searchResult = ref(null)
const filterType = ref('')
const filterSource = ref('')

const SOURCE_LABELS = {
  local_blacklist: '本地黑名单', feodo_tracker: 'Feodo Tracker',
  urlhaus: 'URLhaus', threatfox: 'ThreatFox',
  emerging_threats: 'Emerging Threats', cins_score: 'CINS Score',
}
function sourceLabel(s) { return SOURCE_LABELS[s] || s }
function riskColor(r) {
  if (r >= 0.85) return '#ef4444'
  if (r >= 0.7) return '#f59e0b'
  return '#10b981'
}
function fmtTime(t) {
  if (!t) return ''
  return t.replace('T', ' ').slice(0, 16)
}

const filteredIocs = computed(() => {
  if (!summary.value?.top_iocs) return []
  return summary.value.top_iocs.filter(ioc => {
    if (filterType.value && ioc.type !== filterType.value) return false
    if (filterSource.value && ioc.source !== filterSource.value) return false
    return true
  })
})

// ── 图表 ──────────────────────────────────────────────────
const COLORS = ['#3b82f6','#10b981','#f59e0b','#ef4444','#8b5cf6','#06b6d4']

const pieOption = computed(() => {
  if (!summary.value?.by_source) return {}
  const data = Object.entries(summary.value.by_source).map(([k, v], i) => ({
    name: SOURCE_LABELS[k] || k, value: v,
    itemStyle: { color: COLORS[i % COLORS.length] },
  }))
  return {
    backgroundColor: 'transparent',
    tooltip: { trigger: 'item', backgroundColor: '#fff', borderColor: '#e2e8f0', textStyle: { color: '#0f172a' } },
    legend: { orient: 'vertical', right: 0, top: 'center', textStyle: { color: '#475569', fontSize: 10 }, itemWidth: 10, itemHeight: 10 },
    series: [{
      type: 'pie', radius: ['40%', '70%'], center: ['38%', '50%'],
      data,
      label: { show: false },
      emphasis: { itemStyle: { shadowBlur: 10, shadowColor: 'rgba(0,0,0,0.3)' } },
    }],
  }
})

const typeBarOption = computed(() => {
  if (!summary.value?.by_type) return {}
  const entries = Object.entries(summary.value.by_type)
  return {
    backgroundColor: 'transparent',
    tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#e2e8f0', textStyle: { color: '#0f172a' } },
    grid: { left: 60, right: 20, top: 20, bottom: 30 },
    xAxis: { type: 'value', axisLabel: { color: '#475569', fontSize: 10 }, splitLine: { lineStyle: { color: '#1e2d42' } } },
    yAxis: { type: 'category', data: entries.map(e => e[0] === 'ip' ? 'IP 地址' : '域名'),
             axisLabel: { color: '#475569', fontSize: 11 } },
    series: [{
      type: 'bar', barWidth: 28,
      data: entries.map((e, i) => ({ value: e[1], itemStyle: { color: COLORS[i], borderRadius: [0,4,4,0] } })),
      label: { show: true, position: 'right', color: '#475569', fontSize: 11 },
    }],
  }
})

const tagBarOption = computed(() => {
  if (!summary.value?.by_tag) return {}
  const entries = Object.entries(summary.value.by_tag).slice(0, 10)
  return {
    backgroundColor: 'transparent',
    tooltip: { trigger: 'axis', backgroundColor: '#fff', borderColor: '#e2e8f0', textStyle: { color: '#0f172a' } },
    grid: { left: 90, right: 30, top: 10, bottom: 30 },
    xAxis: { type: 'value', axisLabel: { color: '#475569', fontSize: 10 }, splitLine: { lineStyle: { color: '#1e2d42' } } },
    yAxis: { type: 'category', data: entries.map(e => e[0]).reverse(),
             axisLabel: { color: '#475569', fontSize: 10 } },
    series: [{
      type: 'bar', barWidth: 14,
      data: entries.map((e, i) => ({ value: e[1], itemStyle: { color: COLORS[i % COLORS.length], borderRadius: [0,3,3,0] } })).reverse(),
      label: { show: true, position: 'right', color: '#475569', fontSize: 10 },
    }],
  }
})

// ── 操作 ──────────────────────────────────────────────────
async function loadData() {
  loading.value = true
  try {
    const res = await axios.get('/api/intel/sources')
    summary.value = res.data
  } catch { message.error('加载情报数据失败') }
  finally { loading.value = false }
}

async function doRefresh() {
  refreshStatus.value.running = true
  try {
    await axios.post('/api/intel/refresh')
    message.info('情报拉取已启动，约 10-30 秒完成...')
    // 轮询状态
    const poll = setInterval(async () => {
      const s = await axios.get('/api/intel/refresh/status')
      if (!s.data.running) {
        clearInterval(poll)
        refreshStatus.value.running = false
        await loadData()
        message.success('情报更新完成')
      }
    }, 3000)
  } catch { refreshStatus.value.running = false; message.error('情报拉取失败') }
}

async function doEnrich() {
  try {
    const res = await axios.post('/api/intel/enrich')
    message.success(`已将 ${res.data.updated} 条情报写入图谱`)
  } catch (e) {
    if (e.response?.status === 503) message.warning('Neo4j 未连接，情报写入跳过')
    else message.error('写入失败')
  }
}

async function doSearch() {
  if (!searchQuery.value.trim()) return
  try {
    const res = await axios.get(`/api/intel/ioc/${searchQuery.value.trim()}`)
    searchResult.value = res.data
  } catch { message.error('查询失败') }
}

onMounted(loadData)
</script>

<style scoped>
.intel-page { display: flex; flex-direction: column; gap: 12px; padding-bottom: 16px; }
.intel-header {
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
  padding: 12px 16px; background: var(--bg-card);
  border: 1px solid var(--border); border-radius: var(--radius-md); box-shadow: var(--shadow-sm);
}
.action-btn {
  padding: 5px 14px; border-radius: var(--radius-sm); font-size: 12px;
  cursor: pointer; transition: all 0.15s; border: 1px solid var(--border);
  background: var(--bg-surface); color: var(--text-secondary);
}
.action-btn:hover:not(:disabled) { border-color: var(--accent-blue); color: var(--text-primary); }
.action-btn:disabled { opacity: 0.4; cursor: not-allowed; }
.action-btn.primary { background: rgba(59,130,246,0.1); border-color: var(--accent-blue); color: var(--accent-blue); }
.action-btn.primary:hover:not(:disabled) { background: rgba(59,130,246,0.2); }
.enrich-btn { border-color: rgba(16,185,129,0.4); color: var(--accent-green); background: rgba(16,185,129,0.06); }
.enrich-btn:hover { background: rgba(16,185,129,0.12) !important; }

/* 情报源卡片 */
.sources-row { display: flex; gap: 10px; flex-wrap: wrap; }
.source-card {
  flex: 1; min-width: 140px; max-width: 200px;
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 12px 14px; box-shadow: var(--shadow-sm);
  transition: border-color 0.2s;
}
.source-card.online { border-color: rgba(16,185,129,0.3); }
.source-card.offline { border-color: rgba(239,68,68,0.2); }
.status-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }

.chart-row { display: flex; gap: 12px; }
.card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: var(--radius-md); padding: 14px 16px; box-shadow: var(--shadow-sm);
}
.card-title {
  color: var(--text-secondary); font-size: 11px; font-weight: 600;
  letter-spacing: 0.5px; text-transform: uppercase; margin-bottom: 10px;
}

/* 查询 */
.search-input {
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-primary); padding: 5px 12px; border-radius: var(--radius-sm);
  font-size: 12px; outline: none; width: 240px; transition: border-color 0.15s;
}
.search-input:focus { border-color: var(--accent-blue); }
.search-result {
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  padding: 8px 12px; border-radius: var(--radius-sm); margin-top: 8px;
  border: 1px solid;
}
.search-result.hit { background: rgba(239,68,68,0.06); border-color: rgba(239,68,68,0.3); }
.search-result.miss { background: rgba(16,185,129,0.06); border-color: rgba(16,185,129,0.3); }
.result-badge {
  padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 700;
}
.result-badge.danger { background: rgba(239,68,68,0.15); color: #ef4444; }
.result-badge.safe { background: rgba(16,185,129,0.15); color: #10b981; }

/* IOC 表格 */
.ioc-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.ioc-table th {
  background: var(--bg-surface); color: var(--text-muted); padding: 7px 12px;
  text-align: left; font-size: 10px; font-weight: 600; letter-spacing: 0.5px;
  border-bottom: 1px solid var(--border);
}
.ioc-table td { padding: 6px 12px; border-bottom: 1px solid var(--border); color: var(--text-secondary); }
.ioc-table tr:hover td { background: var(--bg-hover); }
.type-badge {
  padding: 1px 7px; border-radius: 10px; font-size: 10px; font-weight: 600;
}
.type-badge.ip { background: rgba(59,130,246,0.12); color: var(--accent-blue); }
.type-badge.domain { background: rgba(245,158,11,0.12); color: #f59e0b; }
.tag-chip {
  display: inline-block; background: rgba(139,92,246,0.12); color: #a78bfa;
  font-size: 10px; padding: 1px 6px; border-radius: 10px; margin-right: 3px;
}
.tag-chip-sm {
  display: inline-block; background: rgba(139,92,246,0.1); color: #a78bfa;
  font-size: 10px; padding: 1px 5px; border-radius: 8px; margin-right: 2px;
}
.filter-select {
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-secondary); padding: 4px 8px; border-radius: var(--radius-sm);
  font-size: 11px; cursor: pointer; outline: none;
}
.mini-bar-bg { width: 50px; height: 4px; background: var(--border); border-radius: 2px; overflow: hidden; }
.mini-bar-fill { height: 100%; border-radius: 2px; }
</style>
