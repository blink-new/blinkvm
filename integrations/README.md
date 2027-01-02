# Integrations

Packages that plug BlinkVM sandboxes into agent frameworks. Each one runs the framework's shell and file tools in a BlinkVM Linux microVM.

| Folder | Package | Framework |
| --- | --- | --- |
| [langchain/](langchain/) | `langchain-blinkvm` (PyPI) | LangChain Deep Agents sandbox backend (Python) |
| [langchain-js/](langchain-js/) | `@blinkdotnew/langchain-blinkvm` (npm) | LangChain Deep Agents sandbox backend (JavaScript) |
| [mastra/](mastra/) | `@blinkdotnew/blinkvm-mastra` (npm) | Mastra workspace sandbox |
| [ai-sdk/](ai-sdk/) | `@blinkdotnew/blinkvm-ai-sdk` (npm) | Vercel AI SDK tools and sandbox session |

Every package needs a BlinkVM API key in `BLINK_SANDBOX_API_KEY` (from https://app.blinkvm.dev).
