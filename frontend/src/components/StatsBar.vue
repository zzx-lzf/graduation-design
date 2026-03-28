<template>
  <div style="display:flex; gap:10px; margin-bottom:12px">
    <!-- 4个指标卡片 -->
    <div v-for="card in cards" :key="card.key" class="stat-card fade-in"
         :style="{ '--accent': card.color }">
      <div class="stat-icon">{{ card.icon }}</div>
      <div style="flex:1; min-width:0">
        <div class="stat-label">{{ card.label }}</div>
        <div :ref="el => numRefs[card.key] = el" class="stat-value" :style="{ color: card.color }">0</div>
        <div class="stat-sub">{{ card.sub }}</div>
      </div>
      <div class="stat-bar">
        <div class="stat-bar-fill" :style="{ height: card.pct + '%', background: card.color }" />
      </div>
    </div>

    <!-- 饼图卡片 -->
    <div class="card" style="width:200px; padding:14px; flex-shrink:0; display:flex; flex-direction:column">
      <div style="color:var(--text-secondary); font-size:11px; margin-bottom:10px; font-weight:600; letter-spacing:0.5px">
        NODE DISTRIBUTION
      </div>
      <div style="display:flex; align-items:center; gap:12px; flex:1">
        <canvas ref="pieCanvas" width="80" height="80" style="flex-shrink:0" />
        <div style="display:flex; flex-direction:column; gap:5px">
          <div v-for="l in legend" :key="l.label" style="display:flex; align-items:center; gap:6px">
            <span :style="{ width:'8px', height:'8px', borderRadius:'2px', background:l.color, display:'inline-block', flex:'none' }" />
            <span style="color:var(--text-secondary); font-size:11px">{{ l.label }}</span>
            <span style="color:var(--text-primary); font-size:11px; font-family:var(--font-mono); margin-left:auto">{{ l.count }}</span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, watch, nextTick, onMounted, computed } from 'vue'
import { CountUp } from 'countup.js'

const props = defineProps({
  stats: { type: Object, default: () => ({}) },
  riskyCount: { type: Number, default: 0 }
})

const numRefs = ref({})
const pieCanvas = ref(null)
const counters = {}

const legend = computed(() => [
  { label: 'Host',    color: '#3b82f6', count: props.stats.hosts    || 0 },
  { label: 'Service', color: '#10b981', count: props.stats.services || 0 },
  { label: 'Domain',  color: '#f59e0b', count: props.stats.domains  || 0 },
  { label: 'Vuln',    color: '#ef4444', count: props.stats.vulns    || 0 },
])

const cards = computed(() => {
  const n = props.stats.nodes || 1
  return [
    { key:'nodes', label:'图谱节点', sub:'total nodes',  icon:'◈', color:'#3b82f6', pct: 100 },
    { key:'edges', label:'关联边',   sub:'total edges',  icon:'⟷', color:'#06b6d4', pct: Math.min(100, (props.stats.edges||0)/n*30) },
    { key:'risky', label:'高风险',   sub:'high risk',    icon:'⚠', color:'#ef4444', pct: Math.min(100, props.riskyCount/n*100) },
    { key:'vulns', label:'漏洞',     sub:'vulnerabilities', icon:'🔓', color:'#f59e0b', pct: Math.min(100, (props.stats.vulns||0)/n*100) },
  ]
})

function animateTo(key, val) {
  const el = numRefs.value[key]
  if (!el) return
  if (counters[key]) { counters[key].update(val); return }
  counters[key] = new CountUp(el, val, { duration: 1.4, useEasing: true })
  counters[key].start()
}

function drawPie() {
  const canvas = pieCanvas.value
  if (!canvas) return
  const ctx = canvas.getContext('2d')
  const slices = legend.value.map(l => ({ val: l.count, color: l.color }))
  const total = slices.reduce((s, l) => s + l.val, 0) || 1
  ctx.clearRect(0, 0, 80, 80)
  let angle = -Math.PI / 2
  const cx = 40, cy = 40, r = 34
  slices.forEach(s => {
    const sweep = (s.val / total) * Math.PI * 2
    ctx.beginPath(); ctx.moveTo(cx, cy)
    ctx.arc(cx, cy, r, angle, angle + sweep)
    ctx.closePath(); ctx.fillStyle = s.color; ctx.fill()
    angle += sweep
  })
  // 内圆
  ctx.beginPath(); ctx.arc(cx, cy, 20, 0, Math.PI * 2)
  ctx.fillStyle = 'var(--bg-card)' ; ctx.fill()
  ctx.fillStyle = 'var(--text-primary)'; ctx.font = 'bold 12px monospace'
  ctx.textAlign = 'center'; ctx.textBaseline = 'middle'
  ctx.fillText(total, cx, cy)
}

watch(() => [props.stats, props.riskyCount], async ([s, rc]) => {
  await nextTick()
  animateTo('nodes', s.nodes || 0)
  animateTo('edges', s.edges || 0)
  animateTo('risky', rc || 0)
  animateTo('vulns', s.vulns || 0)
  drawPie()
}, { deep: true, immediate: true })

onMounted(drawPie)
</script>

<style scoped>
.stat-card {
  flex: 1;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  padding: 14px 16px;
  display: flex;
  align-items: center;
  gap: 12px;
  position: relative;
  overflow: hidden;
  transition: border-color 0.2s, box-shadow 0.2s;
}
.stat-card::before {
  content: '';
  position: absolute;
  top: 0; left: 0; right: 0;
  height: 2px;
  background: var(--accent);
  opacity: 0.8;
}
.stat-card:hover {
  border-color: var(--accent);
  box-shadow: 0 0 16px color-mix(in srgb, var(--accent) 20%, transparent);
}
.stat-icon { font-size: 22px; opacity: 0.8; }
.stat-label { color: var(--text-secondary); font-size: 11px; font-weight: 600; letter-spacing: 0.5px; text-transform: uppercase; }
.stat-value { font-size: 26px; font-weight: 700; font-family: var(--font-mono); line-height: 1.1; }
.stat-sub { color: var(--text-muted); font-size: 10px; margin-top: 1px; }
.stat-bar {
  width: 4px;
  height: 48px;
  background: var(--border);
  border-radius: 2px;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  overflow: hidden;
}
.stat-bar-fill {
  width: 100%;
  border-radius: 2px;
  transition: height 1s ease;
  min-height: 4px;
}
</style>
