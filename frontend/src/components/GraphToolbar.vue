<template>
  <div class="toolbar">
    <!-- 左侧：类型筛选 -->
    <div style="display:flex; align-items:center; gap:6px">
      <span style="color:var(--text-muted); font-size:11px; font-weight:600; letter-spacing:0.5px">FILTER</span>
      <button v-for="t in types" :key="t.key"
              class="type-btn" :class="{ active: activeTypes.has(t.key) }"
              :style="activeTypes.has(t.key) ? { '--c': t.color } : {}"
              @click="toggleType(t.key)">
        <span class="type-dot" :style="{ background: t.color }" />
        {{ t.label }}
      </button>
    </div>

    <div class="sep" />

    <!-- 搜索 -->
    <div style="position:relative">
      <span style="position:absolute; left:8px; top:50%; transform:translateY(-50%); color:var(--text-muted); font-size:12px; pointer-events:none">⌕</span>
      <input
        v-model="searchVal"
        placeholder="搜索 IP / 域名..."
        class="search-input"
        @input="onSearch"
      />
    </div>

    <div style="margin-left:auto; display:flex; gap:6px">
      <!-- 布局切换 -->
      <select v-model="layout" class="layout-select" @change="$emit('layout', layout)">
        <option value="force">Force</option>
        <option value="circular">Circular</option>
        <option value="radial">Radial</option>
        <option value="dagre">Dagre</option>
      </select>

      <button class="icon-btn" title="重置布局" @click="$emit('reset')">⟳</button>
      <button class="icon-btn" title="导出图片" @click="$emit('export-img')">⬇</button>
      <button class="icon-btn" :class="{ active: isFullscreen }" title="全屏" @click="toggleFullscreen">
        {{ isFullscreen ? '⊡' : '⛶' }}
      </button>
    </div>
  </div>
</template>

<script setup>
import { ref } from 'vue'

const emit = defineEmits(['filter', 'search', 'reset', 'fullscreen', 'layout', 'export-img'])

const types = [
  { key: 'Host',    label: 'Host',    color: '#3b82f6' },
  { key: 'Service', label: 'Service', color: '#10b981' },
  { key: 'Domain',  label: 'Domain',  color: '#f59e0b' },
  { key: 'Vuln',    label: 'Vuln',    color: '#ef4444' },
]

const activeTypes = ref(new Set(['Host', 'Service', 'Domain', 'Vuln']))
const searchVal = ref('')
const isFullscreen = ref(false)
const layout = ref('force')

function toggleType(key) {
  const s = new Set(activeTypes.value)
  s.has(key) ? (s.size > 1 && s.delete(key)) : s.add(key)
  activeTypes.value = s
  emit('filter', new Set(s))
}

let searchTimer = null
function onSearch() {
  clearTimeout(searchTimer)
  searchTimer = setTimeout(() => emit('search', searchVal.value.trim()), 300)
}

function toggleFullscreen() {
  isFullscreen.value = !isFullscreen.value
  emit('fullscreen', isFullscreen.value)
}
</script>

<style scoped>
.toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius-md) var(--radius-md) 0 0;
  border-bottom: none;
}
.sep { width: 1px; height: 20px; background: var(--border); }
.type-btn {
  display: flex; align-items: center; gap: 5px;
  padding: 3px 10px; border-radius: 20px;
  border: 1px solid var(--border);
  background: transparent; color: var(--text-secondary);
  font-size: 11px; cursor: pointer; transition: all 0.15s;
}
.type-btn:hover { border-color: var(--text-muted); color: var(--text-primary); }
.type-btn.active { background: color-mix(in srgb, var(--c) 15%, transparent); border-color: var(--c); color: var(--text-primary); }
.type-dot { width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0; }
.search-input {
  padding: 4px 8px 4px 26px;
  background: var(--bg-surface); border: 1px solid var(--border);
  border-radius: var(--radius-sm); color: var(--text-primary);
  font-size: 12px; width: 160px; outline: none; transition: border-color 0.15s;
}
.search-input:focus { border-color: var(--accent-blue); }
.search-input::placeholder { color: var(--text-muted); }
.layout-select {
  padding: 3px 8px; background: var(--bg-surface);
  border: 1px solid var(--border); border-radius: var(--radius-sm);
  color: var(--text-secondary); font-size: 11px; cursor: pointer; outline: none;
}
.icon-btn {
  width: 28px; height: 28px; border-radius: var(--radius-sm);
  background: var(--bg-surface); border: 1px solid var(--border);
  color: var(--text-secondary); font-size: 13px; cursor: pointer;
  display: flex; align-items: center; justify-content: center; transition: all 0.15s;
}
.icon-btn:hover { border-color: var(--accent-blue); color: var(--text-primary); }
.icon-btn.active { background: color-mix(in srgb, var(--accent-blue) 20%, transparent); border-color: var(--accent-blue); color: var(--accent-blue); }
</style>
