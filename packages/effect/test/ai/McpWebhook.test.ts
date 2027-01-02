import { assert, describe, it } from "@effect/vitest"
import { Cause, Context, Effect, Exit, Fiber, Layer, Queue, Redacted, Schema, Stream } from "effect"
import { McpClient, McpProtocol, McpServer, McpWebhook } from "effect/ai"
import * as FetchHttpClient from "effect/http/FetchHttpClient"
import * as HttpClient from "effect/http/HttpClient"
import * as HttpClientResponse from "effect/http/HttpClientResponse"
import * as TestClock from "effect/testing/TestClock"
import { createHmac } from "node:crypto"
import { makeHttpHarness, MCP_ENDPOINT } from "./McpServer/TestUtils/McpHttpHarness.ts"
import { makeServerLayer } from "./McpServer/TestUtils/McpServerLayer.ts"

// https://github.com/modelcontextprotocol/ext-events/blob/main/specification/beta/events/events.mdx

const secretBytes = Buffer.alloc(32, 7)
const secret = Redacted.make(`whsec_${secretBytes.toString("base64")}`)
const other = Redacted.make(`whsec_${Buffer.alloc(32, 8).toString("base64")}`)

const occurrence = {
  eventId: "evt-1",
  name: "incident.created",
  timestamp: "2026-11-24T00:00:00.000Z",
  data: { id: "INC-1" }
}

// Signed by hand, so that the check is not tested against itself.
const delivery = (body: unknown, options?: { readonly id?: string; readonly seconds?: number }) => {
  const id = options?.id ?? "msg_1"
  const seconds = options?.seconds ?? 0
  const text = typeof body === "string" ? body : JSON.stringify(body)
  const tag = createHmac("sha256", secretBytes).update(`${id}.${seconds}.${text}`).digest("base64")
  return {
    body: text,
    headers: {
      "Webhook-Id": id,
      "Webhook-Timestamp": String(seconds),
      "Webhook-Signature": `v1,${tag}`,
      "X-MCP-Subscription-Id": "sub_1"
    },
    secrets: [secret]
  }
}

const reasonOf = (request: Parameters<typeof McpWebhook.verify>[0]) =>
  McpWebhook.verify(request).pipe(Effect.flip, Effect.map((error) => error.reason))

describe("McpWebhook", () => {
  it.effect("should decode every kind of signed delivery", () =>
    Effect.gen(function*() {
      const ids = { messageId: "msg_1", subscriptionId: "sub_1" }
      const error = { code: -32024, message: "Forbidden", data: { reason: "Access revoked" } }
      assert.deepStrictEqual(yield* McpWebhook.verify(delivery({ ...occurrence, cursor: "c1" })), {
        _tag: "Event",
        ...ids,
        event: { ...occurrence, cursor: "c1" }
      })
      assert.deepStrictEqual(yield* McpWebhook.verify(delivery({ type: "gap", cursor: "c2" })), {
        _tag: "Gap",
        ...ids,
        cursor: "c2"
      })
      assert.deepStrictEqual(yield* McpWebhook.verify(delivery({ type: "terminated", error })), {
        _tag: "Terminated",
        ...ids,
        error
      })
      assert.deepStrictEqual(yield* McpWebhook.verify(delivery({ type: "verification", challenge: "n" })), {
        _tag: "Verification",
        ...ids,
        challenge: "n"
      })
    }))

  it.effect("should accept any signature made with any of the secrets", () =>
    Effect.gen(function*() {
      const request = delivery(occurrence)
      const headers = {
        ...request.headers,
        "Webhook-Signature": `v1a,AAAA v1,AAAA ${request.headers["Webhook-Signature"]}`
      }
      const bytes = new TextEncoder().encode(request.body)
      const verified = yield* McpWebhook.verify({ body: bytes, headers, secrets: [other, secret] })
      assert.strictEqual(verified._tag, "Event")
    }))

  it.effect("should refuse a request that no secret signed as it arrived", () =>
    Effect.gen(function*() {
      const request = delivery(occurrence)
      assert.strictEqual(yield* reasonOf({ ...request, secrets: [other] }), "InvalidSignature")
      assert.strictEqual(yield* reasonOf({ ...request, secrets: [] }), "InvalidSignature")
      assert.strictEqual(yield* reasonOf({ ...request, body: `${request.body} ` }), "InvalidSignature")
      const moved = { ...request.headers, "Webhook-Id": "msg_2" }
      assert.strictEqual(yield* reasonOf({ ...request, headers: moved }), "InvalidSignature")
      for (const name of Object.keys(request.headers)) {
        const headers = Object.fromEntries(Object.entries(request.headers).filter(([key]) => key !== name))
        assert.strictEqual(yield* reasonOf({ ...request, headers }), "InvalidHeaders", name)
      }
      assert.strictEqual(yield* reasonOf(delivery(occurrence, { id: "msg.1" })), "InvalidHeaders")
    }))

  it.effect("should refuse a request signed more than 5 minutes away", () =>
    Effect.gen(function*() {
      yield* TestClock.setTime(1_000_000)
      for (const seconds of [700, 1_300]) {
        assert.strictEqual((yield* McpWebhook.verify(delivery(occurrence, { seconds })))._tag, "Event")
      }
      for (const seconds of [699, 1_301]) {
        assert.strictEqual(yield* reasonOf(delivery(occurrence, { seconds })), "Stale")
      }
    }))

  it.effect("should decode the bytes it checked when the caller reuses its buffer", () =>
    Effect.gen(function*() {
      const request = delivery(occurrence)
      const body = new TextEncoder().encode(request.body)
      const fiber = yield* McpWebhook.verify({ ...request, body }).pipe(
        Effect.forkChild({ startImmediately: true })
      )
      body.fill(32)
      assert.deepInclude(yield* Fiber.join(fiber), { event: occurrence })
    }))

  it.effect("should refuse signed text that is not UTF-8", () =>
    Effect.gen(function*() {
      const request = delivery({ ...occurrence, data: { id: "?" } })
      const body = new TextEncoder().encode(request.body).map((byte) => byte === 63 ? 255 : byte)
      const tag = createHmac("sha256", secretBytes).update("msg_1.0.").update(body).digest("base64")
      const headers = { ...request.headers, "Webhook-Signature": `v1,${tag}` }
      assert.strictEqual(yield* reasonOf({ ...request, headers, body }), "InvalidBody")
    }))

  it.effect("should take only secrets of 24 to 64 bytes", () =>
    Effect.gen(function*() {
      for (const length of [24, 64]) {
        const secrets = [Redacted.make(`whsec_${Buffer.alloc(length, 1).toString("base64")}`)]
        assert.strictEqual(yield* reasonOf({ ...delivery(occurrence), secrets }), "InvalidSignature")
      }
      for (
        const text of [
          "",
          "whsec_",
          secretBytes.toString("base64"),
          ...[23, 65].map((length) => `whsec_${Buffer.alloc(length, 1).toString("base64")}`)
        ]
      ) {
        const exit = yield* McpWebhook.verify({ ...delivery(occurrence), secrets: [Redacted.make(text)] }).pipe(
          Effect.exit
        )
        assert.isTrue(Exit.isFailure(exit) && Cause.hasDies(exit.cause), text)
      }
    }))

  it.effect("should refuse a signed body that is no known delivery", () =>
    Effect.gen(function*() {
      for (const body of ["{", "[]", { type: "later" }, { ...occurrence, type: "later" }, { eventId: "evt-1" }]) {
        assert.strictEqual(yield* reasonOf(delivery(body)), "InvalidBody")
      }
    }))

  it.effect("should receive what an McpServer delivers to an McpClient's subscription", () =>
    Effect.gen(function*() {
      const secret = yield* McpWebhook.makeSecret
      const items = yield* Queue.unbounded<McpServer.EventStreamItem<{ readonly id: string }>>()
      const received = yield* Queue.unbounded<McpWebhook.Delivery>()
      const endpoint = HttpClient.make((request) =>
        Effect.gen(function*() {
          assert(request.body._tag === "Uint8Array")
          const verified = yield* McpWebhook.verify({
            headers: request.headers,
            body: request.body.body,
            secrets: [secret]
          }).pipe(Effect.orDie)
          yield* Queue.offer(received, verified)
          return HttpClientResponse.fromWeb(
            request,
            verified._tag === "Verification"
              ? Response.json({ challenge: verified.challenge })
              : new Response(null, { status: 204 })
          )
        })
      )
      const server = Layer.mergeAll(
        McpServer.event({
          name: "incident.created",
          parameters: Schema.Struct({ team: Schema.String }),
          payload: Schema.Struct({ id: Schema.String }),
          stream: () => Effect.succeed({ cursor: "c0", items: Stream.fromQueue(items) })
        }),
        McpServer.layerEventWebhooks({ principal: Effect.succeed("alice") }).pipe(
          Layer.provide(Layer.succeed(HttpClient.HttpClient, endpoint)),
          Layer.provide(Layer.succeed(McpServer.CallbackGuard, { check: () => Effect.void }))
        )
      ).pipe(Layer.provideMerge(makeServerLayer({ name: "events", protocols: [McpProtocol.v2026_07_28] })))
      const { handler } = yield* makeHttpHarness(server)
      const fetch: typeof globalThis.fetch = Object.assign(
        (input: RequestInfo | URL, init?: RequestInit) => handler(new Request(input, init)),
        { preconnect() {} }
      )
      const client = Context.get(
        yield* Layer.build(
          McpClient.layerHttp({
            name: "test-client",
            version: "1.0.0",
            url: MCP_ENDPOINT,
            protocol: McpProtocol.v2026_07_28,
            extensions: { events: true }
          }).pipe(
            Layer.provide(FetchHttpClient.layer),
            Layer.provide(Layer.succeed(FetchHttpClient.Fetch, fetch))
          )
        ),
        McpClient.McpClient
      )

      const [event] = yield* client.listEvents()
      assert.deepStrictEqual(event.delivery, ["push", "webhook"])
      const target = { event, arguments: { team: "ops" }, url: "https://hooks.example.com/mcp" }
      const subscription = yield* client.subscribeEvent({ ...target, secret, ttl: "10 minutes" })
      assert.isString(subscription.refreshBefore)
      assert.deepInclude(subscription, { cursor: "c0", truncated: false })
      assert.deepInclude(yield* Queue.take(received), {
        _tag: "Verification",
        subscriptionId: subscription.id
      })

      const { name: _, ...event1 } = occurrence
      yield* Queue.offer(items, { _tag: "Event", cursor: "c1", ...event1 })
      assert.deepInclude(yield* Queue.take(received), {
        _tag: "Event",
        subscriptionId: subscription.id,
        event: { ...occurrence, cursor: "c1" }
      })

      yield* client.unsubscribeEvent(target)
      const gone = yield* client.unsubscribeEvent(target).pipe(Effect.flip)
      assert(gone.reason._tag === "ProtocolError")
      assert.strictEqual(gone.reason.code, -32023)
    }))
})
