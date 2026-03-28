<template>
  <a-modal :open="visible" :footer="null" :closable="false" :maskClosable="false"
           :width="420" :bodyStyle="{ background:'var(--bg-card)', padding:'28px 24px' }"
           :style="{ top:'28vh' }">
    <div style="text-align:center">
      <!-- 动态图标 -->
      <div style="position:relative; width:64px; height:64px; margin:0 auto 20px">
        <div style="position:absolute; inset:0; border-radius:50%; border:2px solid var(--accent-blue);
                    animation:spin 2s linear infinite; border-top-color:transparent" />
        <div style="position:absolute; inset:8px; border-radius:50%; border:2px solid var(--accent-cyan);
                    animation:spin 1.5s linear infinite reverse; border-top-color:transparent" />
        <div style="position:absolute; inset:0; display:flex; align-items:center; justify-content:center;
                    font-size:22px">🧠</div>
      </div>

      <div style="color:var(--text-primary); font-size:15px; font-weight:600; margin-bottom:4px">GNN 威胁分析</div>
      <div style="color:var(--text-muted); font-size:12px; margin-bottom:24px">基于 GraphSAGE 轻量化模型</div>

      <!-- 步骤 -->
      <div style="text-align:left; margin-bottom:20px">
        <div v-for="(step, i) in steps" :key="i" class="step-row" :class="stepClass(i)">
          <div class="step-icon">
            <span v-if="i < currentStep">✓</span>
            <span v-else-if="i === currentStep" class="step-spinner" />
            <span v-else style="color:var(--text-muted)">{{ i + 1 }}</span>
          </div>
          <span class="step-text">{{ step }}</span>
          <span v-if="i < currentStep" style="color:var(--accent-green); font-size:10px; margin-left:auto">done</span>
        </div>
      </div>

      <!-- 进度条 -->
      <div style="background:var(--border); border-radius:4px; height:4px; overflow:hidden">
        <div class="progress-fill" :style="{ width: progress + '%' }" />
      </div>
      <div style="color:var(--text-muted); font-size:11px; margin-top:8px">
        {{ Math.round(progress) }}% · {{ steps[currentStep] }}
      </div>
    </div>
  </a-modal>
</template>

<script setup>
import { ref, watch } from 'vue'

const props = defineProps({ visible: Boolean })
const emit = defineEmits(['done'])

const steps = [
  '从 Neo4j 导出图谱子图',
  '节点特征编码（IP / 端口 / 流量）',
  'GraphSAGE 第1层邻居聚合',
  'GraphSAGE 第2层邻居聚合',
  '节点分类推理（正常 / 恶意）',
  '社区发现 & 攻击链推理',
  '生成威胁态势报告',
]

const currentStep = ref(0)
const progress = ref(0)
let timer = null

function stepClass(i) {
  if (i < currentStep.value) return 'done'
  if (i === currentStep.value) return 'active'
  return 'pending'
}

watch(() => props.visible, v => {
  if (!v) { clearInterval(timer); currentStep.value = 0; progress.value = 0; return }
  currentStep.value = 0; progress.value = 0
  const total = steps.length
  timer = setInterval(() => {
    if (currentStep.value < total - 1) {
      currentStep.value++
      progress.value = (currentStep.value / (total - 1)) * 100
    } else {
      clearInterval(timer)
      progress.value = 100
      setTimeout(() => emit('done'), 500)
    }
  }, 360)
})
</script>

<style scoped>
.step-row {
  display: flex; align-items: center; gap: 10px;
  padding: 7px 10px; border-radius: var(--radius-sm);
  margin-bottom: 3px; transition: background 0.2s;
  font-size: 12px;
}
.step-row.done { background: rgba(16,185,129,0.06); }
.step-row.active { background: rgba(59,130,246,0.1); }
.step-row.pending { opacity: 0.4; }
.step-icon {
  width: 20px; height: 20px; border-radius: 50%;
  display: flex; align-items: center; justify-content: center;
  font-size: 11px; flex-shrink: 0;
}
.step-row.done .step-icon { background: rgba(16,185,129,0.2); color: var(--accent-green); }
.step-row.active .step-icon { background: rgba(59,130,246,0.2); color: var(--accent-blue); }
.step-row.pending .step-icon { background: var(--border); color: var(--text-muted); }
.step-text { color: var(--text-secondary); }
.step-row.active .step-text { color: var(--text-primary); font-weight: 500; }
.step-row.done .step-text { color: var(--text-secondary); }
.step-spinner {
  display: inline-block; width: 10px; height: 10px;
  border: 2px solid var(--accent-blue); border-top-color: transparent;
  border-radius: 50%; animation: spin 0.6s linear infinite;
}
.progress-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--accent-blue), var(--accent-cyan));
  border-radius: 4px;
  transition: width 0.35s ease;
}
@keyframes spin { to { transform: rotate(360deg); } }
</style>
