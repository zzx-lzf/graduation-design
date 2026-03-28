import { ref } from 'vue'

// 全局共享状态：ExplainView 写入，GraphView 读取
export const explainHighlight = ref(null)
// { nodeId: string, importantEdges: [{src, dst, score}], subgraphNodeIds: string[] }

export function setExplainHighlight(nodeId, importantEdges = [], subgraphNodeIds = []) {
  explainHighlight.value = { nodeId, importantEdges, subgraphNodeIds }
}

export function clearExplainHighlight() {
  explainHighlight.value = null
}
