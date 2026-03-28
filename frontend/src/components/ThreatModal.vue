<template>
  <a-modal :open="!!node" :footer="null" :width="560" @cancel="$emit('close')"
           :bodyStyle="{ background:'var(--bg-card)', padding:'0' }"
           :style="{ top:'60px' }">
    <template #title>
      <div style="display:flex; align-items:center; gap:10px; padding:4px 0">
        <div :style="{ width:'10px', height:'10px', borderRadius:'50%', background: riskLevel.color,
                       boxShadow: `0 0 8px ${riskLevel.color}` }" />
        <span style="color:var(--text-primary); font-size:14px">威胁节点详情</span>
        <span :style="{ background: riskLevel.bg, color: riskLevel.color, padding:'2px 10px',
                        borderRadius:'20px', fontSize:'11px', fontWeight:600 }">
          {{ riskLevel.label }}
        </span>
      </div>
    </template>

    <div v-if="node">
      <!-- 顶部：仪表盘 + 基本信息 -->
      <div style="display:flex; gap:0; border-bottom:1px solid var(--border)">
        <!-- 仪表盘 -->
        <div style="width:160px; flex-shrink:0; display:flex; flex-direction:column; align-items:center;
                    justify-content:center; padding:20px; background:var(--bg-surface); border-right:1px solid var(--border)">
          <div style="position:relative; width:110px; height:110px">
            <canvas ref="gaugeCanvas" width="110" height="110" />
            <div style="position:absolute; inset:0; display:flex; flex-direction:column; align-items:center; justify-content:center">
              <span :style="{ color: riskLevel.color, fontSize:'26px', fontWeight:700, fontFamily:'var(--font-mono)' }">
                {{ (node.risk * 100).toFixed(0) }}
              </span>
              <span style="color:var(--text-muted); font-size:10px">RISK SCORE</span>
            </div>
          </div>
          <div style="margin-top:8px; text-align:center">
            <div style="color:var(--text-secondary); font-size:11px">{{ node.props?.ip || node.props?.name || 'Unknown' }}</div>
            <div style="color:var(--text-muted); font-size:10px; margin-top:2px">{{ node.id }}</div>
          </div>
        </div>

        <!-- 属性 -->
        <div style="flex:1; padding:16px; overflow-y:auto; max-height:200px">
          <div style="color:var(--text-muted); font-size:10px; font-weight:600; letter-spacing:0.5px; margin-bottom:10px">PROPERTIES</div>
          <div v-for="(val, key) in node.props" :key="key"
               style="display:flex; gap:8px; margin-bottom:6px; font-size:12px">
            <span style="color:var(--text-muted); min-width:70px; flex-shrink:0">{{ key }}</span>
            <span style="color:var(--text-primary); font-family:var(--font-mono); word-break:break-all">{{ val }}</span>
          </div>
        </div>
      </div>

      <!-- 关联节点 -->
      <div style="padding:14px 16px; border-bottom:1px solid var(--border)">
        <div style="color:var(--text-muted); font-size:10px; font-weight:600; letter-spacing:0.5px; margin-bottom:10px">
          CONNECTED NODES ({{ node.neighbors?.length || 0 }})
        </div>
        <div style="display:flex; flex-wrap:wrap; gap:6px">
          <div v-for="nb in (node.neighbors||[]).slice(0,12)" :key="nb.nid"
               style="display:flex; align-items:center; gap:5px; background:var(--bg-surface);
                      border:1px solid var(--border); border-radius:var(--radius-sm); padding:3px 8px">
            <span :style="{ width:'6px', height:'6px', borderRadius:'50%', background: relColor(nb.rel), display:'inline-block' }" />
            <span style="color:var(--text-muted); font-size:10px">{{ nb.rel }}</span>
            <span style="color:var(--text-primary); font-size:11px; font-family:var(--font-mono)">
              {{ nb.neighbor?.ip || nb.neighbor?.name || nb.nid }}
            </span>
          </div>
        </div>
      </div>

      <!-- 处置建议 -->
      <div style="padding:14px 16px">
        <div style="color:var(--text-muted); font-size:10px; font-weight:600; letter-spacing:0.5px; margin-bottom:10px">
          REMEDIATION ACTIONS
        </div>
        <div style="display:flex; flex-direction:column; gap:6px">
          <div v-for="(s, i) in suggestions" :key="i"
               style="display:flex; gap:10px; align-items:flex-start; padding:8px 10px;
                      background:var(--bg-surface); border-radius:var(--radius-sm); border-left:3px solid"
               :style="{ borderLeftColor: i === 0 ? 'var(--risk-high)' : i === 1 ? 'var(--risk-medium)' : 'var(--border-light)' }">
            <span style="color:var(--text-muted); font-size:11px; flex-shrink:0; margin-top:1px">{{ i + 1 }}.</span>
            <span style="color:var(--text-secondary); font-size:12px; line-height:1.5">{{ s }}</span>
          </div>
        </div>
      </div>
    </div>
  </a-modal>
</template>

<script setup>
import { computed, watch, nextTick, ref } from 'vue'

const props = defineProps({ node: { type: Object, default: null } })
defineEmits(['close'])
const gaugeCanvas = ref(null)

const riskLevel = computed(() => {
  const r = props.node?.risk || 0
  if (r >= 0.7) return { label: 'HIGH RISK',   color: '#ef4444', bg: 'rgba(239,68,68,0.15)' }
  if (r >= 0.4) return { label: 'MEDIUM RISK',  color: '#f59e0b', bg: 'rgba(245,158,11,0.15)' }
  return              { label: 'LOW RISK',      color: '#10b981', bg: 'rgba(16,185,129,0.15)' }
})

const suggestions = computed(() => {
  const r = props.node?.risk || 0
  if (r >= 0.7) return [
    '立即隔离该节点，阻断所有入站/出站网络连接',
    '提取该主机的内存镜像和网络流量日志进行取证分析',
    '检查是否存在横向移动行为（SMB/RDP/WMI）',
    '上报安全事件，启动应急响应流程（IR Playbook）',
  ]
  if (r >= 0.4) return [
    '加强对该节点的实时流量监控和告警规则',
    '检查开放端口是否存在未授权访问或弱口令',
    '更新相关服务的安全补丁，修复已知漏洞',
  ]
  return ['保持正常监控频率', '定期执行漏洞扫描']
})

const REL_COLOR = { CONNECTS:'#3b82f6', RUNS:'#10b981', QUERIES:'#f59e0b', HAS_VULN:'#ef4444', HTTP_REQ:'#8b5cf6' }
function relColor(rel) { return REL_COLOR[rel] || '#7a9bbf' }

function drawGauge(risk) {
  const canvas = gaugeCanvas.value
  if (!canvas) return
  const ctx = canvas.getContext('2d')
  ctx.clearRect(0, 0, 110, 110)
  const cx = 55, cy = 60, r = 42
  const start = Math.PI * 0.75, end = Math.PI * 2.25
  // 背景
  ctx.beginPath(); ctx.arc(cx, cy, r, start, end)
  ctx.strokeStyle = 'rgba(255,255,255,0.06)'; ctx.lineWidth = 10; ctx.lineCap = 'round'; ctx.stroke()
  // 渐变弧
  const grad = ctx.createLinearGradient(cx - r, cy, cx + r, cy)
  grad.addColorStop(0, '#10b981'); grad.addColorStop(0.5, '#f59e0b'); grad.addColorStop(1, '#ef4444')
  ctx.beginPath(); ctx.arc(cx, cy, r, start, start + (end - start) * Math.min(risk, 1))
  ctx.strokeStyle = grad; ctx.lineWidth = 10; ctx.lineCap = 'round'; ctx.stroke()
}

watch(() => props.node, async n => { if (!n) return; await nextTick(); drawGauge(n.risk || 0) })
</script>
