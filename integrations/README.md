# Integrations

Packages that plug BlinkVM sandboxes into agent frameworks. Each one runs the framework's shell and file tools in a BlinkVM Linux microVM.

| Folder | Package | Framework |
| --- | --- | --- |
| [langchain/](langchain/) | `langchain-blinkvm` (PyPI) | LangChain Deep Agents sandbox backend (Python) |
| [langchain-js/](langchain-js/) | `@blinkdotnew/langchain-blinkvm` (npm) | LangChain Deep Agents sandbox backend (JavaScript) |
| [llama-index/](llama-index/) | `llama-index-tools-blinkvm` (PyPI) | LlamaIndex agent tools: run code, shell commands and file edits (Python) |
| [mastra/](mastra/) | `@blinkdotnew/blinkvm-mastra` (npm) | Mastra workspace sandbox |

Every package needs a BlinkVM API key in `BLINK_SANDBOX_API_KEY` (from https://app.blinkvm.dev).
