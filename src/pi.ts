import type { ExtensionAPI } from "@earendil-works/pi-coding-agent"
import { maskPayload, restoreToolInput } from "./mask"

export default function secretGuard(pi: ExtensionAPI) {
  pi.on("before_provider_request", (event) => maskPayload(event.payload))

  pi.on("tool_call", (event) => {
    try {
      Object.assign(event.input, restoreToolInput(event.toolName, event.input) as Record<string, unknown>)
    } catch (error) {
      return { block: true, reason: error instanceof Error ? error.message : String(error) }
    }
  })
}
