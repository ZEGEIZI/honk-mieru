# Mieru 分支维护指南

本仓库（`honk-mieru`）跟踪上游 [`honk`](https://github.com/Glassyiris/honk)，并在其上提供纯 Rust 的 **Mieru v3** 出站协议支持，当前对齐上游 [`enfein/mieru`](https://github.com/enfein/mieru) `v3.41.0`。

为了同时满足「低冲突合并上游 `honk` 更新」与「低成本升级 `enfein/mieru` 协议版本」，全部实现采用独立 crate（`crates/honk-mieru`）、独立 `mieru` 子模块及默认开启的 `mieru` Cargo feature（对齐上游 `rprx` 边界）隔离。

## 1. 上游 `honk` 合并触点清单

所有 Mieru 核心逻辑必须保持在隔离路径内，避免在无关上游模块中散落分支。

### 隔离的 Mieru 专属路径（与上游零重叠）

| 路径 | 职责 |
| --- | --- |
| `crates/honk-mieru/` | 独立纯 Rust Mieru v3 协议 crate（`#![forbid(unsafe_code)]`，含 `UPSTREAM.md` 基线） |
| `crates/honk-config/src/node/mieru.rs`、`src/node/mieru/proto.rs` | `MieruConfig` 配置模型、校验、节点身份及纯 Rust proto3 解码器 |
| `crates/honk-config/src/share_link/mieru.rs` | `mierus://` 简洁链接与 `mieru://<base64>` 完整链接解析及规范编码 |
| `crates/honk-config/tests/nodes/mieru.rs` | 配置模型、分享链接、节点身份与代理链资格测试 |
| `crates/honk-outbound/src/runtime/mieru.rs` | 绑定 runtime 代际生命周期的 `MieruRuntime` 延迟初始化客户端槽位 |
| `crates/honk-outbound/src/proxy/mieru/` | `MieruHandler`、`HonkMieruConnector`、`MieruProxyStream`、`MieruUdpTransport` 及单测 |
| `crates/honk-outbound/tests/mieru_feature_boundary.rs` | 关闭 `mieru` 特性时的零分配与 `MissingProtocolHandler` 边界测试 |
| `crates/honk-outbound/tests/mieru_interop.rs` | 对接官方 Go `enfein/mieru` 服务的环回互通测试集 |
| `crates/honk-core/src/subscription/clash/mieru.rs` | Mihomo `type: mieru` YAML 订阅导入器 |
| `crates/honk-core/src/subscription/json/sing_box/mieru.rs` | sing-box / `enfein/mbox` `"type": "mieru"` JSON 订阅导入器 |
| `crates/honk-core/src/subscription/tests/mieru.rs` | 订阅导入测试 |
| `tools/mieru-peer/`、`ci/run-mieru-interop.sh` | 锁定版本的官方 Go `enfein/mieru` 环回服务端夹具与运行脚本 |

### 上游文件中的极简接入点

合并上游 `honk` 时，仅需关注以下少量机械化接入点：

1. **Workspace 清单**：`Cargo.toml`（`members`、`[workspace.dependencies]`、`[profile.release.package.honk-mieru]`）。
2. **`honk-config`**：
   - `src/types.rs`（`NodeProtocol::Mieru` 与 `Capabilities`）
   - `src/node.rs`、`src/node/protocol.rs`、`src/node/validation.rs`、`src/node/draft.rs`、`src/node/wire.rs`（`OutboundConfig::Mieru`、`mieru_*` 扁平字段、代理链单 TCP 端口资格判断）
   - `src/share_link.rs`、`src/share_link/encode.rs`（`mierus://` 与 `mieru://` 分发）
   - `tests/nodes.rs`（`mod mieru;`）
3. **`honk-outbound`**：
   - `Cargo.toml`（`default = ["mieru"]`、`mieru = ["dep:honk-mieru"]`）
   - `src/descriptor.rs`（`PROTOCOL_COUNT`、`DESCRIPTORS`、`protocol_index`、`ss_carrier_index`）
   - `src/proxy/mod.rs`、`src/proxy/registered.rs`（`with_mieru!`）、`src/proxy/registry.rs`（`builtin_protocol_available`）
   - `src/runtime.rs`、`src/runtime/pooled.rs`（`GenerationRuntime::Mieru`、`ProtocolRuntime::Mieru` 及池生命周期分发）
   - `src/group/score/pressure.rs`（`udp_carried` 匹配分支）
4. **`honk-core`**：
   - `Cargo.toml`（`default` 加入 `mieru`、`mieru = ["honk-outbound/mieru"]`、`honk-outbound` 使用 `default-features = false`）
   - `src/subscription.rs`、`src/subscription/clash.rs`、`src/subscription/json/sing_box.rs`、`src/subscription/records.rs`、`src/subscription/tests.rs`
   - `src/clash_api.rs`（`NodeProtocol::Mieru => "Mieru"`）
   - `src/native_api/catalog.rs`（`endpoint(false)`）、`src/native_api/secrets.rs`（对 `username` / `password` 脱敏）
5. **构建与文档**：`Justfile`、`ci/outbound-ci.sh`、`AGENTS.md`、`doc/*/reference/nodes.md`、`doc/README.md`。
6. `.github/workflows/release.yml`, `.github/workflows/ci.yml` — 关闭默认特性的发布构建须显式保留 `mieru`。CI 使用锁定版本的 Go 服务端做互通测试，并单独检查关闭 Mieru 特性的构建。

### 合并上游 `honk` 的标准步骤

```bash
git fetch upstream
git merge upstream/main
# 解决少量枚举分支或 PROTOCOL_COUNT 冲突（保持 NodeProtocol::Mieru 位于末尾索引）
just fmt-check
just outbound-ci
just mieru-interop
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY cargo test --workspace --no-fail-fast
```

提示：若上游 `honk` 新增了 `NodeProtocol` 变体，只需将 `descriptor.rs` 中的 `PROTOCOL_COUNT` 加 1，并将 `NodeProtocol::Mieru` 保持在最后一个索引位置，即可避免扰动上游索引表。

## 2. 升级 `enfein/mieru` 协议版本

`crates/honk-mieru/UPSTREAM.md` 记录了当前锁定的 `enfein/mieru` 版本标签、提交哈希，以及 Go 包到 Rust 模块的 1:1 对应关系。

### 协议升级 SOP

1. **查看上游变更范围**（对照 `crates/honk-mieru/UPSTREAM.md` 中记录的基线版本与目标标签）：
   ```bash
   git log --stat <old-tag>..<new-tag> -- \
     docs/protocol.md pkg/cipher pkg/protocol pkg/congestion pkg/mathext \
     pkg/rng pkg/common apis/trafficpattern apis/client apis/common \
     pkg/appctl/url.go pkg/appctl/proto
   ```
2. **按 1:1 模块映射移植变更**到 `crates/honk-mieru/src/`，并同步更新 `crates/honk-mieru/src/lib.rs` 中的 `UPSTREAM_PROTOCOL_VERSION`。
3. **同步配置、proto3 与分享链接变更**（若 `TrafficPattern`、`ClientConfig` 或 `mierus://` 参数有新增字段）：
   - `crates/honk-config/src/node/mieru.rs`
   - `crates/honk-config/src/node/mieru/proto.rs`
   - `crates/honk-config/src/share_link/mieru.rs`
   - `crates/honk-core/src/subscription/clash/mieru.rs` 与 `json/sing_box/mieru.rs`
4. **升级官方 Go 互通测试服务端锁定版本**：
   ```bash
   cd tools/mieru-peer
   go get github.com/enfein/mieru/v3@<new-tag>
   go mod tidy
   ```
5. **运行全量验证**：
   ```bash
   cargo test -p honk-mieru
   just mieru-interop
   just outbound-ci
   ```
6. **更新 `crates/honk-mieru/UPSTREAM.md`** 中的版本标签、提交哈希与变更记录。
