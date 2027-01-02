/**
 * Receives the webhook deliveries of MCP Events (SEP-3415).
 *
 * `McpClient.subscribeEvent` gives a server a callback URL and a secret, and
 * the server POSTs signed deliveries to that URL. {@link makeSecret} creates
 * the secret, and {@link verify} checks a request against it and decodes what
 * it delivers. The receiver needs no connection to the server, so it can run
 * in another process than the subscriber.
 *
 * Storage is the application's: saving the secret before subscribing, dropping
 * repeated deliveries, saving cursors and refreshing subscriptions.
 *
 * @stability experimental
 * @since 4.1.6
 */
import * as Clock from "../Clock.ts"
import * as Mac from "../crypto/Mac.ts"
import * as SecureRandom from "../crypto/SecureRandom.ts"
import * as Effect from "../Effect.ts"
import * as Base64 from "../encoding/Base64.ts"
import * as Headers from "../http/Headers.ts"
import * as Layer from "../Layer.ts"
import * as Redacted from "../Redacted.ts"
import * as Result from "../Result.ts"
import * as Schema from "../Schema.ts"
import * as McpSchema from "./McpSchema.ts"

const SECRET_PREFIX = "whsec_"

/**
 * A verified delivery.
 *
 * **Details**
 *
 * - `Event` carries one occurrence.
 * - `Gap` says that events were skipped, and carries the cursor to go on from.
 * - `Terminated` says that the server ended the subscription, and why.
 * - `Verification` asks whether the endpoint wants deliveries: answer with
 *   status 200 and the JSON body `{ "challenge": challenge }`.
 *
 * `messageId` is the same on every retry of a delivery. `subscriptionId` names
 * the subscription by the `id` that `McpClient.subscribeEvent` returns, and is
 * the one part that the signature does not cover.
 *
 * @stability experimental
 * @category models
 * @since 4.1.6
 */
export type Delivery =
  & { readonly messageId: string; readonly subscriptionId: string }
  & (
    | { readonly _tag: "Event"; readonly event: McpSchema.EventOccurrence }
    | { readonly _tag: "Gap"; readonly cursor: string | null }
    | {
      readonly _tag: "Terminated"
      readonly error: { readonly code: number; readonly message: string; readonly data?: unknown }
    }
    | { readonly _tag: "Verification"; readonly challenge: string }
  )

/**
 * Error for a request that is not a delivery signed with one of the secrets.
 *
 * **Details**
 *
 * - `InvalidHeaders`: a required header is missing or malformed.
 * - `Stale`: the request was signed more than 5 minutes ago, or ahead of time.
 * - `InvalidSignature`: no secret made any of the signatures.
 * - `InvalidBody`: the signature is right, but the body is no known delivery.
 *
 * @stability experimental
 * @category errors
 * @since 4.1.6
 */
export class McpWebhookError extends Schema.Error<McpWebhookError>("effect/ai/McpWebhook/McpWebhookError")({
  _tag: Schema.tag("McpWebhookError"),
  reason: Schema.Literals(["InvalidHeaders", "Stale", "InvalidSignature", "InvalidBody"])
}) {
  override get message(): string {
    return `MCP webhook request refused: ${this.reason}`
  }
}

/**
 * Creates a signing secret from 32 random bytes, in the form that
 * `McpClient.subscribeEvent` sends and {@link verify} takes.
 *
 * @stability experimental
 * @category constructors
 * @since 4.1.6
 */
export const makeSecret: Effect.Effect<Redacted.Redacted<string>> = SecureRandom.SecureRandom.pipe(
  Effect.flatMap((random) => random.randomBytes(32)),
  Effect.map((bytes) => Redacted.make(`${SECRET_PREFIX}${Base64.encode(bytes)}`)),
  Effect.provide(SecureRandom.layerWebCrypto)
)

/**
 * Checks that a request is a delivery signed with one of `secrets`, and
 * decodes it.
 *
 * **Details**
 *
 * The signature is checked before the body is parsed. Pass the secret of the
 * subscription the request is for; while a secret is being replaced, pass both.
 * Giving every subscription its own callback URL tells them apart, also for the
 * verification that arrives before `McpClient.subscribeEvent` has returned an
 * id.
 *
 * **Gotchas**
 *
 * `body` must be the raw request body, not JSON that was parsed and written
 * again. A valid delivery can arrive more than once, so drop a repeated
 * `messageId`, and store the delivery before answering with a 2xx status: the
 * server does not send it again after that. Its data comes from outside, and
 * should be trusted no more than a tool result.
 *
 * The signature proves which secret was used, and not the `subscriptionId`, so
 * pass only secrets of one subscription and compare the id with the one stored
 * for it. A server retries a refused delivery unless the status is 410 or 413;
 * 410 suits an `InvalidBody`. A secret that is not `whsec_` and the base64 of 24
 * to 64 bytes is a defect.
 *
 * **Example** (Answering a webhook request)
 *
 * ```ts
 * import { Effect, type Redacted } from "effect"
 * import { McpWebhook } from "effect/ai"
 * import { HttpServerRequest, HttpServerResponse } from "effect/http"
 *
 * declare const secret: Redacted.Redacted<string>
 * // Undefined until `subscribeEvent` has returned.
 * declare const subscriptionId: string | undefined
 * declare const store: (delivery: McpWebhook.Delivery) => Effect.Effect<void>
 *
 * const handler = Effect.gen(function*() {
 *   const request = yield* HttpServerRequest.HttpServerRequest
 *   const delivery = yield* McpWebhook.verify({
 *     headers: request.headers,
 *     body: new Uint8Array(yield* request.arrayBuffer),
 *     secrets: [secret]
 *   })
 *   if (delivery._tag === "Verification") {
 *     return yield* HttpServerResponse.json({ challenge: delivery.challenge })
 *   }
 *   if (delivery.subscriptionId !== subscriptionId) {
 *     // The server tries again, by when the id is known.
 *     return HttpServerResponse.empty({ status: 503 })
 *   }
 *   yield* store(delivery)
 *   return HttpServerResponse.empty()
 * }).pipe(
 *   Effect.catchTag("McpWebhookError", ({ reason }) =>
 *     Effect.succeed(HttpServerResponse.empty({ status: reason === "InvalidBody" ? 410 : 401 })))
 * )
 * ```
 *
 * @stability experimental
 * @category decoding
 * @since 4.1.6
 */
export const verify: (request: {
  readonly headers: Headers.Input
  readonly body: Uint8Array | string
  readonly secrets: ReadonlyArray<Redacted.Redacted<string>>
}) => Effect.Effect<Delivery, McpWebhookError> = Effect.fnUntraced(function*(request) {
  const headers = Headers.fromInput(request.headers)
  const messageId = headers["webhook-id"]
  const timestamp = headers["webhook-timestamp"]
  const signatures = headers["webhook-signature"]
  const subscriptionId = headers["x-mcp-subscription-id"]
  if (
    messageId === undefined || !MESSAGE_ID.test(messageId) || timestamp === undefined || !TIMESTAMP.test(timestamp) ||
    signatures === undefined || subscriptionId === undefined || subscriptionId === ""
  ) {
    return yield* refuse("InvalidHeaders")
  }
  const now = yield* Clock.currentTimeMillis
  if (Math.abs(now - Number(timestamp) * 1000) > TOLERANCE_MS) return yield* refuse("Stale")

  const body = typeof request.body === "string" ? encoder.encode(request.body) : request.body
  const prefix = encoder.encode(`${messageId}.${timestamp}.`)
  const signed = new Uint8Array(prefix.length + body.length)
  signed.set(prefix)
  signed.set(body, prefix.length)
  if (!(yield* isSigned(signed, signatures, request.secrets))) return yield* refuse("InvalidSignature")

  // The bytes that were checked: the caller may have reused its own meanwhile.
  const payload = yield* Effect.try(() => decoder.decode(signed.subarray(prefix.length))).pipe(
    Effect.flatMap(decodeBody),
    Effect.mapError(() => refuse("InvalidBody"))
  )
  const id = { messageId, subscriptionId }
  switch (payload.type) {
    case undefined: {
      const { type: _, ...event } = payload
      return { _tag: "Event", ...id, event }
    }
    case "gap":
      return { _tag: "Gap", ...id, cursor: payload.cursor ?? null }
    case "terminated":
      return { _tag: "Terminated", ...id, error: payload.error }
    case "verification":
      return { _tag: "Verification", ...id, challenge: payload.challenge }
  }
})

// =============================================================================
// Internal
// =============================================================================

const SIGNATURE_PREFIX = "v1,"
const TOLERANCE_MS = 5 * 60_000
// The characters the extension allows, which keep the id apart from the dots of the signed text.
const MESSAGE_ID = /^[A-Za-z0-9_-]+$/
const TIMESTAMP = /^\d{1,12}$/
const encoder = new TextEncoder()
// Replacing broken text would deliver something else than what was signed.
const decoder = new TextDecoder("utf-8", { fatal: true })

const refuse = (reason: McpWebhookError["reason"]) => new McpWebhookError({ reason })

// A body with a top-level `type` is a control envelope, and any other is an occurrence.
const Body = Schema.Union([
  Schema.Struct({
    type: Schema.Literal("gap"),
    cursor: Schema.optional(Schema.NullOr(Schema.String))
  }),
  Schema.Struct({
    type: Schema.Literal("terminated"),
    error: Schema.Struct({
      code: Schema.Int,
      message: Schema.String,
      data: Schema.optional(Schema.Unknown)
    })
  }),
  Schema.Struct({ type: Schema.Literal("verification"), challenge: Schema.String }),
  Schema.Struct({ ...McpSchema.EventOccurrence.fields, type: Schema.optional(Schema.Never) })
])

const decodeBody = Schema.decodeUnknownEffect(Schema.fromJsonString(Body))

const MacLive = Mac.layerWebCrypto.pipe(Layer.provide(SecureRandom.layerWebCrypto))

const secretKey = (secret: Redacted.Redacted<string>) => {
  const text = Redacted.value(secret)
  const bytes = Base64.decode(text.slice(SECRET_PREFIX.length))
  return text.startsWith(SECRET_PREFIX) && Result.isSuccess(bytes) &&
      bytes.success.length >= 24 && bytes.success.length <= 64
    ? Effect.orDie(Mac.key(Mac.hmacSha256, bytes.success))
    : Effect.die(new Error("An MCP webhook secret must be whsec_ and the base64 of 24 to 64 bytes"))
}

const isSigned = Effect.fnUntraced(function*(
  signed: Uint8Array,
  signatures: string,
  secrets: ReadonlyArray<Redacted.Redacted<string>>
) {
  const mac = yield* Mac.Mac
  const keys = yield* Effect.forEach(secrets, secretKey)
  const tags = yield* Effect.forEach(keys, (key) => Effect.orDie(mac.sign(key, signed)))
  return signatures.split(" ").some((signature) => {
    if (!signature.startsWith(SIGNATURE_PREFIX)) return false
    const sent = Base64.decode(signature.slice(SIGNATURE_PREFIX.length))
    return Result.isSuccess(sent) && tags.some((tag) => Mac.timingSafeEqual(tag, sent.success))
  })
}, Effect.provide(MacLive))
