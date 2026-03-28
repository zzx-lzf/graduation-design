<template>
  <div class="panel fade-in">
    <div style="display:flex; align-items:center; gap:8px; margin-bottom:14px">
      <button class="back-btn" @click="$emit('back')">← 返回</button>
      <span style="color:var(--text-primary); font-size:13px; font-weight:600">节点详情</span>
      <button v-if="node.risk >= 0.4" class="threat-btn" @click="$emit('open-modal')">
        ⚠ 威胁详情
      </button>
    </div>

    <!-- 风险评分条 -->
    <div style="background:var(--bg-surface); border:1px solid var(--border); border-radius:var(--radius-sm);
                padding:12px; margin-bottom:12px">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px">
        <span style="color:var(--text-secondary); font-size:11px">RISK SCORE</span>
        <span :style="{ color: riskColor, fontSize:'18px', fontWeight:700, fontFamily:'var(--font-mono)' }">
          {{ (node.risk * 100).toFixed(1) }}%
        </span>
      </div>
      <div style="background:var(--border); border-radius:3px; height:6px; overflow:hidden">
        <div :style="{ width:(node.risk*100)+'%', height:'100%', background: riskGradient, borderRadius:'3px', transition:'width 0.8s ease' }" />
      </div>
      <div style="display:flex; justify-content:space-between; margin-top:4px">
        <span style="color:var(--text-muted); font-size:10px">低风险</span>
        <span style="color:var(--text-muted); font-size:10px">高风险</span>
      </div>
    </div>

    <!-- 属性 -->
    <div class="section-label">PROPERTIES</div>
    <div style="display:flex; flex-direction:column; gap:4px; margin-bottom:12px">
      <div v-for="(val, key) in node.props" :key="key"
           style="display:flex; gap:8px; padding:5px 8px; background:var(--bg-surface);
                  border-radius:var(--radius-sm); font-size:11px">
        <span style="color:var(--text-muted); min-width:60px; flex-shrink:0">{{ key }}</span>
        <span style="color:var(--text-primary); font-family:var(--font-mono); word-break:break-all">{{ val }}</span>
      </div>
    </div>

    <!-- 关联节点 -->
    <div class="section-label">NEIGHBORS ({{ node.neighbors?.length || 0 }})</div>
    <div style="display:flex; flex-direction:column; gap:3px">
      <div v-for="nb in node.neighbors" :key="nb.nid"
           style="display:flex; align-items:center; gap:7px; padding:5px 8px;
                  background:var(--bg-surface); border-radius:var(--radius-sm); font-size:11px">
        <span :style="{ width:'6px', height:'6px', borderRadius:'50%', background: relColor(nb.rel), display:'inline-block', flex:'none' }" />
        <span style="color:var(--text-muted); min-width:60px; flex-shrink:0">{{ nb.rel }}</span>
        <span style="color:var(--text-primary); font-family:var(--font-mono)">
          {{ nb.neighbor?.ip || nb.neighbor?.name || nb.nid }}
        </span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({ node: { type: Object, required: true } })
defineEmits(['back', 'open-modal'])

const riskColor = computed(() => {
  const r = props.node.risk
  if (r >= 0.7) return '#ef4444'
  if (r >= 0.4) return '#f59e0b'
  return '#10b981'
})

const riskGradient = computed(() =>
  `linear-gradient(90deg, #10b981, #f59e0b ${props.node.risk * 100}%, #ef4444)`
)

const REL_COLOR = { CONNECTS:'#3b82f6', RUNS:'#10b981', QUERIES:'#f59e0b', HAS_VULN:'#ef4444', HTTP_REQ:'#8b5cf6' }
function relColor(rel) { return REL_COLOR[rel] || '#7a9bbf' }
</script>

<style scoped>
.panel { display: flex; flex-direction: column; }
.section-label {
  color: var(--text-muted); font-size: 10px; font-weight: 600;
  letter-spacing: 0.8px; margin-bottom: 6px;
}
.back-btn {
  padding: 3px 10px; border-radius: var(--radius-sm);
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-secondary); font-size: 11px; cursor: pointer; transition: all 0.15s;
}
.back-btn:hover { border-color: var(--accent-blue); color: var(--text-primary); }
.threat-btn {
  margin-left: auto; padding: 3px 10px; border-radius: var(--radius-sm);
  background: rgba(239,68,68,0.1); border: 1px solid rgba(239,68,68,0.3);
  color: #ef4444; font-size: 11px; cursor: pointer; transition: all 0.15s;
}
.threat-btn:hover { background: rgba(239,68,68,0.2); }
</style>
