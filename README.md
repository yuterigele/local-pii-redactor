# local-pii-redactor

[![CI](https://github.com/yuterigele/local-pii-redactor/actions/workflows/ci.yml/badge.svg)](https://github.com/yuterigele/local-pii-redactor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yuterigele/local-pii-redactor?color=22c55e)](https://github.com/yuterigele/local-pii-redactor/releases/latest)
[![Hugging Face](https://img.shields.io/badge/Hugging_Face-Weights-FFD21E?logo=huggingface&logoColor=000)](https://huggingface.co/terigele/local-pii-redactor-0.5b)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.22+-00ADD8.svg)](gateway/go.mod)
[![Model](https://img.shields.io/badge/Base_Model-Qwen2.5--0.5B--Instruct-6f42c1.svg)](train/train_colab.ipynb)

**本地可逆隐私脱敏微专家模型 & 零依赖 Go 透明代理网关**  
**Local Reversible PII Redaction Micro-Expert Model & Zero-Dependency Go Transparent Proxy Gateway**

[中文说明](#中文文档) | [English](#english-documentation)

<p align="center">
  <a href="https://github.com/yuterigele/repo-tree">
    <img src="./repo-tree.svg" alt="repo-tree" width="760" />
  </a>
</p>


---

<a id="中文文档"></a>
## 中文文档

`local-pii-redactor` 基于 `Qwen/Qwen2.5-0.5B-Instruct`（全量 `bf16` 微调并量化为 `Q4_K_M` GGUF 与 `INT4` ONNX），配合单文件 Go 语言 OpenAI 兼容透明脱敏网关（[gateway/main.go](gateway/main.go)），在不将明文个人隐私、云厂商密钥或数据库连接串暴露给云端大模型的前提下，实现**对话自动脱敏、云端推理与 SSE 流式实时还原**。

### 1. 工作原理架构图

```mermaid
flowchart LR
    Client["Grok Build (原 Cursor) / Codex / Claude / Gemini"] -->|"POST /v1/chat/completions 等"| GW["Go Transparent Gateway (:8080)"]
    subgraph GW_PIPE["Go 内存脱敏与还原引擎 (零落盘)"]
        Cache["SHA-256 历史消息缓存 (跳过重复推理)"]
        LocalLLM["本地 0.5B Q4_K_M 推理 (llama-server :8081)"]
        Regex["高确定性正则兜底 (sk-/LTAI5t/DB_URI/ID)"]
        Policy["策略引擎 (enabled_types + allowlist)"]
        MemDict["请求级内存字典 (TYPE_N 映射, 请求结束销毁)"]
        SSEBuf["SSE 前瞻缓冲区 (跨 Chunk 占位符还原)"]
    end
    GW -->|"提取新 user/tool 消息"| Cache
    Cache -->|"未命中"| LocalLLM
    LocalLLM -->|"严格逐字校验"| Regex
    Regex --> Policy
    Policy --> MemDict
    MemDict -->|"脱敏后文本 (PERSON_1, API_KEY_1)"| Router["多上游模型路由表"]
    Router -->|"deepseek-*"| DS["DeepSeek API"]
    Router -->|"gpt-* / o1-*"| OAI["OpenAI API"]
    Router -->|"claude-*"| CLD["Anthropic 兼容 API"]
    DS & OAI & CLD -->|"SSE / JSON 响应"| SSEBuf
    SSEBuf -->|"100% 还原后 Flush"| Client
```

### 2. 量化权重与目录结构

| 格式 | 输出路径 | 文件大小 | 适用运行环境 |
| --- | --- | ---: | --- |
| **BF16 原始微调权重** | `train/merged_model/model.safetensors` | `942.32 MiB` (`988,097,824` B) | PyTorch / Transformers |
| **GGUF (`Q4_K_M`)** | `release_weights/local-pii-redactor-0.5b-q4_k_m.gguf` | `379.38 MiB` (`397,807,584` B) | `llama.cpp` / Ollama（[Modelfile](release_weights/Modelfile)） |
| **ONNX (`INT4`)** | `release_weights/onnx_int4/` | `313.77 MiB` (`329,010,646` B) | `onnxruntime-genai` / 前端 / 端侧 CPU |

从 Hugging Face Hub 下载量化权重（[terigele/local-pii-redactor-0.5b](https://huggingface.co/terigele/local-pii-redactor-0.5b)）：
```bash
# 下载 GGUF Q4_K_M 与 Ollama Modelfile
hf download terigele/local-pii-redactor-0.5b local-pii-redactor-0.5b-q4_k_m.gguf Modelfile --local-dir ./release_weights

# 下载 INT4 ONNX 权重（可选）
hf download terigele/local-pii-redactor-0.5b --include "onnx_int4/*" --local-dir ./release_weights
```

项目目录：
- `data_gen/`：[build_dataset.py](data_gen/build_dataset.py)（30,000 条训练 + 1,000 条验证合成与严格校验）
- `train/`：[train_colab.ipynb](train/train_colab.ipynb)（Colab L4 24GB bf16 全量微调）
- `eval/`：[benchmark.py](eval/benchmark.py)、[baseline_report.md](eval/baseline_report.md)、[final_report.md](eval/final_report.md)
- `release_weights/`：`Q4_K_M` GGUF、`INT4` ONNX 与 Ollama [Modelfile](release_weights/Modelfile)
- `gateway/`：[main.go](gateway/main.go)、[main_test.go](gateway/main_test.go)、[config.yaml](gateway/config.yaml)、[Dockerfile](gateway/Dockerfile) 与根目录 [docker-compose.yml](docker-compose.yml)

### 3. 20 条对抗测试集对比报告

评测脚本：[eval/benchmark.py](eval/benchmark.py) ｜ 完整明细：[eval/final_report.md](eval/final_report.md)（共 20 条样本、51 个黄金敏感实体）。

| 指标 | GLiNER 基线 (`gliner_multi_pii-v1`) | 纯 0.5B (`Q4_K_M`) | Go 网关端到端 (`0.5B + json.Indent + 正则`) |
| --- | ---: | ---: | ---: |
| **严格召回率 (Strict Recall)** | 62.7% (32/51) | 49.0% (25/51) | **96.1% (49/51)** |
| **严格精确率 / F1** | 76.2% / 68.8% | 92.6% / 64.1% | **100.0% / 98.0%** |
| **总误杀数 (False Positives)** | 9 (严格: 10) | 1 (严格: 2) | **0** |
| **困难负样本 0 误杀通过率** | 2/5 (6 处误杀) | 5/5 (0 误杀) | **5/5 (0 误杀)** |
| **嵌套 JSON 召回 / 结构合法率** | 72.7% / 4/5 | 0.0% / 5/5 | **100.0% (22/22) / 5/5 (全部 JSON 6/6)** |
| **开发密钥 / 中英混排严格召回** | 50.0% / 58.8% | 83.3% / 88.2% | **100.0% / 88.2%** |
| **100% 字节级可逆还原** | N/A | 18/20 (90.0%) | **20/20 (100.0%)** |
| **单条平均耗时 (Mean)** | 151.8 ms (P50: 24.9 ms) | 233.2 ms | **275.1 ms** (P50: 271.9 ms) |

> **工程预处理与兜底机制**：Go 网关在将文本送入 0.5B 模型前，自动检测紧凑型 JSON 片段并使用标准库 `json.Indent` 临时格式化再推理，随后将识别出的实体跨度精确映射回原始紧凑 JSON 的字节偏移（不破坏原格式与浮点字面量）；叠加高确定性正则兜底（`sk-`/`LTAI5t`/`AKIA`/`ghp_`/JWT/`DB_URI`/手机/身份证/邮箱）后，无需重训模型即将总严格召回率由 `49.0%` 提升至 **`96.1%`**（嵌套 JSON **`100.0%`**、`0` 误杀）。

### 4. 一键启动命令

#### 方式 A：Docker Compose 一键拉起（推荐）
```bash
# 设置你需要的云端上游 API Key（未设置时也可由客户端请求头透传 Authorization）
export OPENAI_API_KEY="sk-..."
export DEEPSEEK_API_KEY="sk-..."

docker compose up -d --build
```
- `llama-server` 监听 `:8081`，加载 `release_weights/local-pii-redactor-0.5b-q4_k_m.gguf`
- `pii-gateway` 监听 `:8080`，通过 [gateway/config.yaml](gateway/config.yaml) 路由请求

#### 方式 B：本地二进制直跑（零 Python 依赖）
可从 [GitHub Releases (`v0.2.0`)](https://github.com/yuterigele/local-pii-redactor/releases/tag/v0.2.0) 直接下载预编译二进制（Windows / Linux / macOS `arm64` & `amd64`，附 `SHA256SUMS.txt`）：
```bash
# 1. 启动本地推理后端（llama-server 或 Ollama）
llama-server -m release_weights/local-pii-redactor-0.5b-q4_k_m.gguf --port 8081 --ctx-size 2048

# 2. 启动 Go 透明网关（或自行在 gateway/ 目录 go build）
./pii-gateway-windows-amd64.exe -config gateway/config.yaml -demo demo/index.html
```

*(若使用 Ollama：`cd release_weights && ollama create local-pii-redactor -f Modelfile`)*

#### 独立日志脱敏 / 还原接口（`POST /v1/redact` & `POST /v1/restore`）
```bash
curl -s http://127.0.0.1:8080/v1/redact \
  -H "Content-Type: application/json" \
  -d '{"text":"客户张伟手机 13800138000，AK=LTAI5t8xKp9mN2qR4vW7yZ1a"}'

# 返回：{"entities":[...],"mapping":{"<API_KEY_1>":"LTAI5t8xKp9mN2qR4vW7yZ1a","<PERSON_1>":"张伟","<PHONE_1>":"13800138000"},"redacted_text":"客户<PERSON_1>手机 <PHONE_1>，AK=<API_KEY_1>"}

curl -s http://127.0.0.1:8080/v1/restore \
  -H "Content-Type: application/json" \
  -d '{"text":"已处理 <PERSON_1> 的请求","mapping":{"<PERSON_1>":"张伟"}}'
```

### 5. 接入主流 AI 编程工具（Grok Build / Codex CLI / Claude Code / Gemini CLI / Continue / OpenAI SDK）

网关原生支持四大协议端点，全部复用同一套本地 0.5B 脱敏引擎 + 内存字典 + SSE 跨 Chunk 前瞻还原：

| 协议端点 | 适配工具 | 路由 / 上游 |
| --- | --- | --- |
| `POST /v1/chat/completions` | Grok Build（原 Cursor）/ Continue / OpenAI SDK | [gateway/config.yaml](gateway/config.yaml) 多前缀路由（`deepseek-*` / `gpt-*` / `gemini-*` / `claude-*`） |
| `POST /v1/responses` | **Codex CLI** / OpenAI Responses SDK | OpenAI 上游 `/v1/responses`（含 `function_call_output` 与流式还原） |
| `POST /v1/messages` | **Claude Code** / Anthropic SDK | `https://api.anthropic.com/v1/messages`（含 `tool_result` 与 `text_delta`/`thinking_delta`/`input_json_delta` 还原） |
| `POST /v1beta/models/*:generateContent` / `:streamGenerateContent` | **Gemini CLI** / Google GenAI SDK | `https://generativelanguage.googleapis.com`（支持 `?alt=sse` 与 `?key=` / `x-goog-api-key` 透传） |

1. **Grok Build（原 Cursor）**：
   - 打开 `Settings` → `Models` → 开启 **`Override OpenAI Base URL`**，填入 `http://127.0.0.1:8080/v1`。
   - 直接切换 `gpt-4o`、`deepseek-chat`、`deepseek-reasoner`、`gemini-2.5-flash` 等模型。
2. **Codex CLI**：
   ```bash
   export OPENAI_BASE_URL="http://127.0.0.1:8080/v1"
   export OPENAI_API_KEY="sk-your-key"
   codex
   ```
3. **Claude Code**：
   ```bash
   export ANTHROPIC_BASE_URL="http://127.0.0.1:8080"
   export ANTHROPIC_API_KEY="sk-ant-your-key"
   claude
   ```
4. **Gemini CLI / Google GenAI SDK**：
   ```bash
   export GOOGLE_GEMINI_BASE_URL="http://127.0.0.1:8080"
   export GEMINI_API_KEY="AIza..."
   gemini
   ```
5. **Continue (VS Code / JetBrains)**：
   编辑 `~/.continue/config.yaml`：
   ```yaml
   models:
     - name: Safe DeepSeek Chat
       provider: openai
       model: deepseek-chat
       apiBase: http://127.0.0.1:8080/v1
       apiKey: YOUR_KEY_OR_PLACEHOLDER
   ```
6. **OpenAI Python / Node.js SDK**：
   ```bash
   export OPENAI_BASE_URL="http://127.0.0.1:8080/v1"
   export OPENAI_API_KEY="sk-your-key"
   ```
   ```python
   from openai import OpenAI

   client = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key="sk-your-key")
   resp = client.chat.completions.create(
       model="deepseek-chat",  # 或 gpt-4o / gemini-2.5-flash / claude-sonnet-4
       messages=[{"role": "user", "content": "帮张伟排查 postgres://admin:Pass123@10.0.1.5:5432/prod 报错"}],
       stream=True,
   )
   for chunk in resp:
       print(chunk.choices[0].delta.content or "", end="", flush=True)
   ```

### 6. 本地交互演示台（`demo/index.html`）

启动 Go 网关后（默认监听 `http://127.0.0.1:8080`，已启用 CORS），直接双击或在浏览器打开零依赖单文件页面 [demo/index.html](demo/index.html)，即可：
- 一键体验 4 组典型场景（中英混排工单、云厂商 AK/SK 日志、紧凑嵌套 JSON、困难负样本）
- 动态开关 12 类 `enabled_types` 与编辑 `allowlist` 白名单
- 实时查看脱敏耗时、JSON 合法性校验、内存映射表，并点击“一键还原”验证逐字 100% 一致

### 7. 开源协议

本项目基于 [Apache License 2.0](LICENSE) 开源（与基座模型 `Qwen/Qwen2.5-0.5B-Instruct` 协议一致）。

---

<a id="english-documentation"></a>
## English Documentation

`local-pii-redactor` combines a full-parameter `bf16` fine-tuned `Qwen/Qwen2.5-0.5B-Instruct` specialist (exported to `Q4_K_M` GGUF and `INT4` ONNX) with a zero-Python single-binary Go `net/http` OpenAI-compatible proxy ([gateway/main.go](gateway/main.go)). Sensitive entities—Chinese/English PII, cloud AK/SK keys, database URIs, and nested config secrets—are redacted locally into ephemeral `<TYPE_N>` placeholders before leaving your machine, then restored transparently across both non-streaming and SSE streaming responses.

### Key Capabilities
- **Multi-Format Quantized Weights (`release_weights/`)**:
  - `local-pii-redactor-0.5b-q4_k_m.gguf`: `379.38 MiB` (`397,807,584` bytes) for `llama.cpp` / Ollama ([Modelfile](release_weights/Modelfile))
  - `onnx_int4/`: `313.77 MiB` (`329,010,646` bytes) via `onnxruntime-genai` for CPU/edge/browser runtimes
- **20-Case Adversarial Benchmark Summary ([eval/final_report.md](eval/final_report.md))**:
  - **Go Gateway End-to-End (`0.5B Q4_K_M + json.Indent + Regex Fallback`)**: **96.1% Strict Recall (49/51)**, **100.0% Precision / 98.0% F1**, **0 False Positives** (Hard Negatives **5/5** clean), **100.0% Nested JSON Recall (22/22)** with **5/5** (`6/6` all JSON) valid JSON integrity, **20/20 byte-exact reversibility**, mean latency **275.1 ms** (vs GLiNER 62.7% recall, 9 FPs).
  - **Pure 0.5B Q4_K_M (without gateway preprocessing)**: 88.2% CN/EN Mixed recall, 83.3% Dev Logs & Secrets recall, 0/5 hard-negative FPs, 0.0% on compact no-space JSON (bridged cleanly by the gateway's `json.Indent` preprocessing + exact byte-offset projection).
- **Zero-Disk Transparent Go Gateway (`gateway/`)**:
  - `POST /v1/chat/completions` (Grok Build / formerly Cursor, Continue, DeepSeek, OpenAI SDK, Gemini OpenAI-compat)
  - `POST /v1/responses` (**Codex CLI** / OpenAI Responses API, including `function_call_output` and SSE restore)
  - `POST /v1/messages` (**Claude Code** / Anthropic Messages API, including `tool_result` and `text_delta`/`thinking_delta`/`input_json_delta` restore)
  - `POST /v1beta/models/*:generateContent` & `:streamGenerateContent` (**Gemini CLI** / Google GenAI SDK, including `?alt=sse` restore)
  - `POST /v1/redact` & `POST /v1/restore`: Standalone endpoints for log sanitization pipelines with configurable `enabled_types`, `allowlist`, and `regex_fallback_enabled`.

### Quick Start
- Prebuilt gateway binaries (Windows, Linux, macOS `arm64` & `amd64` + `SHA256SUMS.txt`): [GitHub Releases (`v0.2.0`)](https://github.com/yuterigele/local-pii-redactor/releases/tag/v0.2.0)
- Quantized weights (`GGUF Q4_K_M`, `Modelfile`, `INT4 ONNX`): [Hugging Face (`terigele/local-pii-redactor-0.5b`)](https://huggingface.co/terigele/local-pii-redactor-0.5b)
```bash
# Download quantized weights from Hugging Face Hub
hf download terigele/local-pii-redactor-0.5b local-pii-redactor-0.5b-q4_k_m.gguf Modelfile --local-dir ./release_weights

# Option 1: Docker Compose (llama-server + Go gateway)
docker compose up -d --build

# Option 2: Prebuilt binary or build from source
llama-server -m release_weights/local-pii-redactor-0.5b-q4_k_m.gguf --port 8081 --ctx-size 2048
cd gateway && go build -ldflags="-s -w" -o pii-gateway . && ./pii-gateway -config config.yaml -demo ../demo/index.html
```
Point **Grok Build (formerly Cursor)** / **Codex CLI** (`OPENAI_BASE_URL=http://127.0.0.1:8080/v1`), **Claude Code** (`ANTHROPIC_BASE_URL=http://127.0.0.1:8080`), **Gemini CLI** (`GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8080`), **Continue** (`apiBase`), or open [demo/index.html](demo/index.html) in a browser to test redaction/restoration interactively.

### License
Licensed under the [Apache License 2.0](LICENSE).
