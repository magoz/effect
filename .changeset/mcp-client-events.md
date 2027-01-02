---
"effect": patch
---

Add MCP Events (SEP-3415) webhooks to `McpClient` with `listEvents`, `subscribeEvent` and `unsubscribeEvent`, and `McpWebhook` to verify and decode their deliveries. A custom `McpClient.Transport` now also gets event types as the target of `request` and `isCallable`.
