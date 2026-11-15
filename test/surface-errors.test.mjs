import assert from "node:assert/strict"
import test from "node:test"
import { PerchPlugin } from "../index.mjs"

function json(payload, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { "content-type": "application/json" } })
}

const ticket = { ok: true, ticket: "test-ticket", ticketId: "test-id", runId: "test-run" }
const denied = { ok: false, errorCode: "perch_surface_required", error: "Surface access denied." }

async function setup(t, upstream, getAuth = async () => ({ access: "test-access" })) {
  const calls = []
  const originalFetch = globalThis.fetch
  t.after(() => { globalThis.fetch = originalFetch })
  globalThis.fetch = async (url, init) => {
    const stage = new URL(url).pathname.split("/").pop()
    calls.push(stage)
    return upstream(stage, init)
  }
  const plugin = await PerchPlugin()
  const provider = await plugin.auth.loader(getAuth)
  const chat = (model = "perch-auto", stream = false) => provider.fetch("https://example.invalid/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({ model, messages: [{ role: "user", content: "test" }], stream }),
  })
  return { calls, chat }
}

async function assertError(response, status, code, stage) {
  assert.equal(response.status, status)
  assert.equal(response.headers.get("X-Magpie-Sign-In"), status === 401 ? "expired" : null)
  const { error } = await response.json()
  assert.equal(error.code, code)
  assert.equal(error.stage, stage)
  assert.ok(error.message.includes(stage))
  return error.message
}

for (const model of ["deepseek-flash", "perch-auto"]) {
  test(`${model}: a ticket is followed by exactly one rejected model call`, async (t) => {
    let modelRequest
    const { calls, chat } = await setup(t, (stage, init) => {
      if (stage === "turn-ticket") return json(ticket)
      modelRequest = init
      return json(denied, 403)
    })

    const message = await assertError(await chat(model), 403, denied.errorCode, "model-call")
    assert.ok(message.includes(denied.error))
    assert.match(message, /官方入口|集成权限/)
    assert.deepEqual(calls, ["turn-ticket", "model-call"])
    assert.equal(new Headers(modelRequest.headers).get("x-perch-turn-ticket"), ticket.ticket)
    const body = JSON.parse(modelRequest.body)
    assert.equal(body.strictManual, model === "deepseek-flash")
    assert.equal(Boolean(body.manualModelOptionId), model === "deepseek-flash")
  })
}

test("an unrelated 403 preserves the model error and its own explanation", async (t) => {
  const blocked = { error: "Model unavailable on this plan.", errorCode: "starter_model_blocked" }
  const { chat, calls } = await setup(t, (stage) => stage === "turn-ticket" ? json(ticket) : json(blocked, 403))
  const message = await assertError(await chat(), 403, blocked.errorCode, "model-call")
  assert.ok(message.includes(blocked.error))
  assert.doesNotMatch(message, /官方入口|集成权限/)
  assert.deepEqual(calls, ["turn-ticket", "model-call"])
})

const ticketFailures = [
  ["surface denial", () => json(denied, 403), 403, denied.errorCode],
  ["expired session", () => json({ errorCode: "expired_session" }, 401), 401, "expired_session"],
  ["missing ticket", () => json({ ok: true, ticketId: "id", runId: "run" }), 502, "bad_upstream"],
  ["expired ticket", () => json({ ...ticket, expiresAt: "2000-01-01T00:00:00Z" }), 502, "bad_upstream"],
  ["invalid JSON", () => new Response("{"), 502, "bad_upstream"],
  ["network failure", () => { throw new TypeError("offline") }, 502, "upstream_unreachable"],
]
for (const [name, reply, status, code] of ticketFailures) {
  test(`turn-ticket: ${name} stops the request`, async (t) => {
    const { calls, chat } = await setup(t, reply)
    await assertError(await chat(), status, code, "turn-ticket")
    assert.deepEqual(calls, ["turn-ticket"])
  })
}

test("simultaneous requests can each consume a shared ticket rejection", async (t) => {
  const { calls, chat } = await setup(t, () => json(denied, 403))
  const responses = await Promise.all([chat(), chat()])
  for (const response of responses) await assertError(response, 403, denied.errorCode, "turn-ticket")
  assert.deepEqual(calls, ["turn-ticket"])
})

test("an unstructured ticket error does not expose its payload", async (t) => {
  const { chat } = await setup(t, () => json("sensitive-test-value", 403))
  const message = await assertError(await chat(), 403, "403", "turn-ticket")
  assert.doesNotMatch(message, /sensitive-test-value/)
})

test("a successful ticket and model call return the normal completion", async (t) => {
  const { chat, calls } = await setup(t, (stage) =>
    stage === "turn-ticket" ? json(ticket) : json({ ok: true, text: "hello" }))
  const response = await chat()
  assert.equal(response.status, 200)
  assert.equal((await response.json()).choices[0].message.content, "hello")
  assert.deepEqual(calls, ["turn-ticket", "model-call"])
})

test("a session change during mint keeps each model call with its own credentials", async (t) => {
  let auth = { access: "first" }
  let mintStarted, releaseMint
  const started = new Promise((resolve) => { mintStarted = resolve })
  const held = new Promise((resolve) => { releaseMint = resolve })
  const modelCredentials = []
  const { chat } = await setup(t, async (stage, init) => {
    const headers = new Headers(init.headers)
    const bearer = headers.get("authorization")
    if (stage === "turn-ticket") {
      if (bearer === "Bearer first") {
        mintStarted()
        await held
      }
      return json({ ...ticket, ticket: `issued-to-${bearer}` })
    }
    modelCredentials.push([bearer, headers.get("x-perch-turn-ticket")])
    return json({ ok: true, text: "hello" })
  }, async () => auth)

  const first = chat()
  await started
  auth = { access: "second" }
  const second = chat()
  releaseMint()
  const responses = await Promise.all([first, second])
  for (const response of responses) assert.equal(response.status, 200)
  assert.deepEqual(modelCredentials.sort(), [
    ["Bearer first", "issued-to-Bearer first"],
    ["Bearer second", "issued-to-Bearer second"],
  ])
})

test("a successful upstream event stream still returns OpenAI chunks", async (t) => {
  const upstream = 'data: {"type":"answer_delta","text":"hello"}\n\ndata: {"type":"done","ok":true}\n\n'
  const { chat, calls } = await setup(t, (stage) => stage === "turn-ticket" ? json(ticket)
    : new Response(upstream, { headers: { "content-type": "text/event-stream" } }))
  const response = await chat("perch-auto", true)
  assert.equal(response.status, 200)
  assert.match(response.headers.get("content-type"), /text\/event-stream/)
  const frames = (await response.text()).trimEnd().split("\n\n").map((frame) => frame.slice("data: ".length))
  assert.equal(frames.pop(), "[DONE]")
  const choices = frames.map((frame) => JSON.parse(frame).choices[0])
  assert.ok(choices.some((choice) => choice.delta.content === "hello"))
  assert.equal(choices.at(-1).finish_reason, "stop")
  assert.deepEqual(calls, ["turn-ticket", "model-call"])
})
