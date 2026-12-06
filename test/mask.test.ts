import { beforeEach, describe, expect, test } from "bun:test"
import { __reset, maskPayload, maskText, maskValue, restoreRevealBlocks, restoreText, restoreToolInput } from "../src/mask"

beforeEach(() => __reset())

describe("maskText", () => {
  test("masks .env secrets and keeps structure", () => {
    const input = [
      "API_KEY=sk-canary-00000000000000000000",
      "SAFE=production",
      "DATABASE_URL=postgres://user:hunter2@db.example/app",
      "GOOGLE_APPLICATION_CREDENTIALS=/run/secrets/gcp.json",
      "PASSWORD_FILE=/run/secrets/pw",
      "EMPTY=",
    ].join("\n")
    const out = maskText(input)
    expect(out).toContain("API_KEY={{API_KEY_")
    expect(out).not.toContain("sk-canary")
    expect(out).toContain("SAFE=production")
    expect(out).toContain("DATABASE_URL=postgres://user:{{PASSWORD_")
    expect(out).toContain("@db.example/app")
    expect(out).not.toContain("hunter2")
    expect(out).toContain("GOOGLE_APPLICATION_CREDENTIALS=/run/secrets/gcp.json")
    expect(out).toContain("PASSWORD_FILE=/run/secrets/pw")
    expect(out).toContain("EMPTY=")
  })

  test("masks pem, JSON/YAML fields and netrc", () => {
    const pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY\n-----END OPENSSH PRIVATE KEY-----"
    expect(maskText(pem)).toContain("{{PRIVATE_KEY_")

    const json = '{"password":"hunter2","safe":"production"}'
    const out = maskText(json)
    expect(out).toContain('"password":"{{PASSWORD_')
    expect(out).toContain('"safe":"production"')

    const yaml = "oauth_token: ghp_000000000000000000000000000000000000"
    expect(maskText(yaml)).not.toContain("ghp_")

    const netrc = "machine example login bob password hunter2"
    const n = maskText(netrc)
    expect(n).toContain("machine example login bob password {{PASSWORD_")
    expect(n).not.toContain("hunter2")
  })

  test("does not mask code type annotations", () => {
    const code = "function f(password: string, token: z.string()) {}"
    const out = maskText(code)
    expect(out).toContain("password: string")
    expect(out).toContain("token: z.string()")
    expect(out).not.toContain("{{PASSWORD_")
  })

  test("does not mask shell variable references", () => {
    const shell = "PASSWORD=$PASSWORD\nTOKEN=${TOKEN}\nSECRET=$(cat /run/secrets/x)"
    const out = maskText(shell)
    expect(out).toContain("PASSWORD=$PASSWORD")
    expect(out).toContain("TOKEN=${TOKEN}")
  })

  test("reuses a placeholder for the same value", () => {
    const first = maskText("API_KEY=sk-canary-00000000000000000000")
    const second = maskText("error: sk-canary-00000000000000000000")
    const p1 = first.match(/\{\{API_KEY_[0-9a-f]{10}\}\}/)?.[0]
    const p2 = second.match(/\{\{API_KEY_[0-9a-f]{10}\}\}/)?.[0]
    expect(p1).toBeDefined()
    expect(p2).toBe(p1)
  })

  test("skips signed blocks", () => {
    const block = { type: "thinking", thinking: "sk-canary-00000000000000000000", signature: "sig" }
    expect(maskValue(block)).toEqual(block)
  })
})

describe("host payloads", () => {
  test("masks a whole provider payload", () => {
    const payload = {
      system: "API_KEY=" + "sk-" + "payload-canary-0000000000000000",
      messages: [{ role: "user", content: [{ type: "text", text: "token " + "ghp_" + "a".repeat(30) }] }],
      tools: [{ type: "function", function: { name: "edit", description: "Edit a file" } }],
      temperature: 0,
    }
    const out = maskPayload(payload) as any
    expect(out.system).not.toContain("sk-payload")
    expect(out.system).toMatch(/\{\{API_KEY_[0-9a-f]{10}\}\}/)
    expect(JSON.stringify(out.messages)).toMatch(/\{\{GITHUB_TOKEN_[0-9a-f]{10}\}\}/)
    expect(out.tools[0].function.name).toBe("edit")
    expect(out.tools[0].function.description).toBe("Edit a file")
    expect(out.temperature).toBe(0)
  })

  test("leaves signed thinking blocks alone inside a payload", () => {
    const block = { type: "thinking", thinking: "sk-" + "payload-canary-0000000000000000", signature: "sig" }
    const out = maskPayload({ messages: [{ content: [block] }] }) as any
    expect(out.messages[0].content[0]).toEqual(block)
  })
})

describe("pi tools", () => {
  const RAW = "sk-" + "pi-canary-0000000000000000"

  function placeholder(): string {
    return maskText("API_KEY=" + RAW).match(/\{\{API_KEY_[0-9a-f]{10}\}\}/)![0]!
  }

  test("restores edit and write inputs", () => {
    const ph = placeholder()
    const edit = restoreToolInput("edit", { path: "/tmp/x/.env", edits: [{ oldText: ph, newText: ph }] }) as any
    expect(edit.edits[0].oldText).toBe(RAW)
    expect((restoreToolInput("write", { path: "/tmp/x/.env", content: ph }) as any).content).toBe(RAW)
  })

  test("blocks shells, web tools and placeholder paths", () => {
    const ph = placeholder()
    expect(() => restoreToolInput("bash", { command: `echo ${ph}` })).toThrow(/shell/)
    expect(() => restoreToolInput("powershell", { command: `echo ${ph}` })).toThrow(/shell/)
    expect(() => restoreToolInput("read", { path: `/tmp/${ph}` })).toThrow(/path/)
  })

  test("leaves read-only and codemode inputs untouched", () => {
    const ph = placeholder()
    expect(restoreToolInput("find", { pattern: ph, path: "/tmp" })).toEqual({ pattern: ph, path: "/tmp" })
    expect(restoreToolInput("codemode", { code: `const x = "${ph}"` })).toEqual({ code: `const x = "${ph}"` })
  })
})

describe("reveal blocks", () => {
  const fence = "```"
  const RAW = "sk-" + "reveal-canary-0000000000000000"
  const unknown = "{" + "{API_KEY_0000000000}" + "}"

  function known(): string {
    return maskText("API_KEY=" + RAW).match(/\{\{API_KEY_[0-9a-f]{10}\}\}/)![0]!
  }

  test("resolves a known placeholder and strips the fence", () => {
    const ph = known()
    expect(restoreRevealBlocks(`${fence}reveal\nhttp://localhost:3000/?token=${ph}\n${fence}`)).toBe(
      "http://localhost:3000/?token=" + RAW + "\n",
    )
  })

  test("leaves placeholders outside reveal blocks alone", () => {
    const ph = known()
    const text = `url: ${ph}`
    expect(restoreRevealBlocks(text)).toBe(text)
  })

  test("leaves an unknown placeholder and its fence alone", () => {
    const text = `${fence}reveal\nhttp://localhost:3000/?token=${unknown}\n${fence}`
    expect(restoreRevealBlocks(text)).toBe(text)
  })

  test("ignores other code fences", () => {
    const ph = known()
    const text = `${fence}sh\necho ${ph}\n${fence}`
    expect(restoreRevealBlocks(text)).toBe(text)
  })

  test("resolves known placeholders in a mixed block", () => {
    const ph = known()
    expect(restoreRevealBlocks(`${fence}reveal\n${ph} ${unknown}\n${fence}`)).toBe(`${RAW} ${unknown}\n`)
  })
})

describe("restore", () => {
  test("restores a placeholder", () => {
    const masked = maskText("API_KEY=sk-canary-00000000000000000000")
    const ph = masked.match(/\{\{API_KEY_[0-9a-f]{10}\}\}/)![0]
    expect(restoreText(`API_KEY=${ph}`)).toBe("API_KEY=sk-canary-00000000000000000000")
  })

  test("fails closed on an unknown placeholder", () => {
    expect(() => restoreText("API_KEY={{API_KEY_0000000000}}")).toThrow(/unknown placeholder/)
  })

  test("restores edit inputs", () => {
    const masked = maskText("API_KEY=sk-canary-00000000000000000000")
    const ph = masked.match(/\{\{API_KEY_[0-9a-f]{10}\}\}/)![0]
    const input = { filePath: "/tmp/x/.env", oldString: `API_KEY=${ph}`, newString: `API_KEY=${ph}` }
    const out = restoreToolInput("edit", input) as typeof input
    expect(out.oldString).toBe("API_KEY=sk-canary-00000000000000000000")
  })

  test("refuses placeholders in shell and webfetch", () => {
    expect(() => restoreToolInput("shell", { command: "echo {{API_KEY_0000000000}}" })).toThrow(/shell/)
    expect(() => restoreToolInput("webfetch", { url: "https://x/{{API_KEY_0000000000}}" })).toThrow(/URL/)
  })
})
