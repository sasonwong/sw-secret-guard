import type { ExtensionAPI } from "@earendil-works/pi-coding-agent"
import { maskPayload, restoreRevealBlocks, restoreToolInput } from "./mask"

function reveal(message: any): any {
  if (message?.role !== "assistant" || !Array.isArray(message.content)) return message

  let changed = false
  const content = message.content.map((part: any) => {
    if (part?.type !== "text" || typeof part.text !== "string") return part
    const text = restoreRevealBlocks(part.text)
    if (text === part.text) return part
    changed = true
    return { ...part, text }
  })

  return changed ? { ...message, content } : message
}

export default function secretGuard(pi: ExtensionAPI) {
  pi.on("before_provider_request", (event) => maskPayload(event.payload))

  pi.on("message_end", (event) => {
    const message = reveal(event.message)
    if (message !== event.message) return { message }
  })

  pi.on("tool_call", (event) => {
    try {
      Object.assign(event.input, restoreToolInput(event.toolName, event.input) as Record<string, unknown>)
    } catch (error) {
      return { block: true, reason: error instanceof Error ? error.message : String(error) }
    }
  })
}
