# Examples

One minimal, working project per stack. Each has its own `.github/workflows/ci.yml` on `runs-on: blink` and a README linking its guide at https://blinkvm.dev/guides/.

| Stack | Folder | Guide |
| --- | --- | --- |
| Node.js with pnpm | [node/](node/) | https://blinkvm.dev/guides/node-pnpm-bun/ |
| Python with uv and pytest | [python/](python/) | https://blinkvm.dev/guides/python-uv-pytest/ |
| Go | [go/](go/) | https://blinkvm.dev/guides/go/ |
| Rust with Cargo | [rust/](rust/) | https://blinkvm.dev/guides/rust-cargo/ |
| Java with Maven | [java/](java/) | https://blinkvm.dev/guides/java-gradle-maven/ |
| Docker Buildx with layer cache | [docker/](docker/) | https://blinkvm.dev/guides/docker-buildx-layer-cache/ |
| Monorepo with pnpm workspaces and Turborepo | [monorepo/](monorepo/) | https://blinkvm.dev/guides/monorepo-turborepo-nx/ |

GitHub runs workflows only from the repository root, so these workflows do not run inside this repository. Copy a folder to the root of a new repository to try it.

The change in every case is the same one line:

```yaml
runs-on: blink   # was ubuntu-latest
```
