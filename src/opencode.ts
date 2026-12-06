import { Plugin } from "@opencode/plugin"
import { maskEvent, restoreToolInput } from "./mask"

export default Plugin.define({
  id: "secret-guard",
  async setup(ctx) {
    await ctx.session.hook("context", (event) => {
      maskEvent(event)
    })
    await ctx.session.hook("compaction", (event) => {
      maskEvent(event)
    })
    await ctx.session.hook("generate", (event) => {
      maskEvent(event)
    })
    await ctx.session.hook("title", (event) => {
      maskEvent(event)
    })
    await ctx.tool.hook("execute.before", (event) => {
      const toolEvent = event as any
      toolEvent.input = restoreToolInput(toolEvent.tool, toolEvent.input)
    })
  },
})
