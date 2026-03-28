<template>
  <div class="panel fade-in">
    <div class="panel-header">
      <span>威胁分析结果</span>
      <span style="color:var(--text-muted); font-size:11px; font-family:var(--font-mono)">
        {{ riskyNodes.length }} threats
      </span>
    </div>

    <template v-if="riskyNodes.length">
      <!-- 高风险节点 -->
      <div class="section-label">HIGH RISK NODES</div>
      <div style="display:flex; flex-direction:column; gap:4px; margin-bottom:14px">
        <div v-for="node in riskyNodes.slice(0, 12)" :key="node.id"
             class="risk-item" @click="$emit('select', node)">
          <div style="display:flex; align-items:center; gap:7px; flex:1; min-width:0">
            <div class="risk-dot" :style="{ background: riskColor(node.risk) }" />
            <span class="risk-id">{{ node.id }}</span>
          </div>
          <div style="display:flex; align-items:center; gap:6px; flex-shrink:0">
            <div class="risk-bar-wrap">
              <div class="risk-bar-fill" :style="{ width: (node.risk*100)+'%', background: riskColor(node.risk) }" />
            </div>
            <span class="risk-pct" :style="{ color: riskColor(node.risk) }">
              {{ (node.risk * 100).toFixed(0) }}%
            </span>
          </div>
        </div>
      </div>

      <div style="height:1px; background:var(--border); margin-bottom:12px" />

      <!-- 攻击集群 -->
      <div class="section-label">ATTACK CLUSTERS</div>
      <div style="display:flex; flex-direction:column; gap:6px">
        <div v-for="c in clusters" :key="c.community_id" class="cluster-card">
          <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:8px">
            <div style="display:flex; align-items:center; gap:6px">
              <span style="color:var(--text-muted); font-size:10px; font-family:var(--font-mono)">CLUSTER #{{ c.community_id }}</span>
              <span style="color:var(--text-muted); font-size:10px">· {{ c.size }} nodes</span>
            </div>
            <span :style="{ background: riskBg(c.avg_risk), color: riskColor(c.avg_risk),
                            padding:'1px 8px', borderRadius:'20px', fontSize:'11px', fontWeight:600 }">
              {{ (c.avg_risk * 100).toFixed(0) }}%
            </span>
          </div>
          <div style="color:var(--text-muted); font-size:10px; margin-bottom:5px">推测攻击链</div>
          <div style="display:flex; align-items:center; flex-wrap:wrap; gap:3px">
            <template v-for="(node, i) in c.attack_chain" :key="i">
              <span style="background:var(--bg-surface); border:1px solid var(--border); border-radius:4px;
                           padding:2px 7px; font-size:10px; font-family:var(--font-mono); color:var(--text-primary)">
                {{ node }}
              </span>
              <span v-if="i < c.attack_chain.length - 1" style="color:var(--accent-red); font-size:10px">→</span>
            </template>
          </div>
        </div>
      </div>
    </template>

    <div v-else style="padding:40px 0; text-align:center">
      <div style="font-size:32px; margin-bottom:10px; opacity:0.3">🔍</div>
      <div style="color:var(--text-muted); font-size:12px">点击「运行 GNN 分析」开始检测</div>
    </div>
  </div>
</template>

<script setup>
defineProps({
  riskyNodes: { type: Array, default: () => [] },
  clusters:   { type: Array, default: () => [] },
})
defineEmits(['select'])

function riskColor(r) {
  if (r >= 0.7) return '#ef4444'
  if (r >= 0.4) return '#f59e0b'
  return '#10b981'
}
function riskBg(r) {
  if (r >= 0.7) return 'rgba(239,68,68,0.12)'
  if (r >= 0.4) return 'rgba(245,158,11,0.12)'
  return 'rgba(16,185,129,0.12)'
}
</script>

<style scoped>
.panel { display: flex; flex-direction: column; }
.panel-header {
  display: flex; justify-content: space-between; align-items: center;
  padding-bottom: 12px; margin-bottom: 12px;
  border-bottom: 1px solid var(--border);
  color: var(--text-primary); font-size: 13px; font-weight: 600;
}
.section-label {
  color: var(--text-muted); font-size: 10px; font-weight: 600;
  letter-spacing: 0.8px; margin-bottom: 8px;
}
.risk-item {
  display: flex; align-items: center; gap: 8px;
  padding: 6px 10px; border-radius: var(--radius-sm);
  background: var(--bg-surface); border: 1px solid var(--border);
  cursor: pointer; transition: border-color 0.15s, background 0.15s;
}
.risk-item:hover { border-color: var(--border-light); background: var(--bg-hover); }
.risk-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.risk-id { color: var(--text-primary); font-size: 11px; font-family: var(--font-mono); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.risk-bar-wrap { width: 48px; height: 4px; background: var(--border); border-radius: 2px; overflow: hidden; }
.risk-bar-fill { height: 100%; border-radius: 2px; transition: width 0.8s ease; }
.risk-pct { font-size: 11px; font-family: var(--font-mono); font-weight: 600; min-width: 30px; text-align: right; }
.cluster-card {
  background: var(--bg-surface); border: 1px solid var(--border);
  border-radius: var(--radius-sm); padding: 10px 12px;
  transition: border-color 0.15s;
}
.cluster-card:hover { border-color: var(--border-light); }
</style>
