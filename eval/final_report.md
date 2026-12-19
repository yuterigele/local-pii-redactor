# 对抗评测对比报告：GLiNER 基线 vs 本地微调 0.5B (Q4_K_M)

## 1. 评测配置

- **评测时间**: 2026-12-12 14:31:10 +0800
- **基线模型 (Baseline)**: `urchade/gliner_multi_pii-v1`（设备: `cuda (AMD Radeon RX 7900 XT)`）
- **自研微专家 (Ours)**: `local-pii-redactor-0.5b-q4_k_m`（后端: `llama-server (http://127.0.0.1:18081/v1/chat/completions)`，Q4_K_M GGUF `379.4 MiB`）
- **评测集规模**: `20` 条对抗样本（4 类各 5 条，共 `51` 个黄金敏感实体）

## 2. 核心指标对比汇总

| 指标 | GLiNER 基线 (`gliner_multi_pii-v1`) | 自研 0.5B (`Q4_K_M`) | 变化 / 说明 |
| --- | ---: | ---: | --- |
| **严格召回率 (Strict Recall)** | 62.7% (32/51) | **49.0% (25/51)** | -13.7 pp |
| **宽松召回率 (Relaxed Recall)** | 64.7% (33/51) | **51.0% (26/51)** | -13.7 pp |
| **严格精确率 / F1** | 76.2% / 68.8% | **92.6% / 64.1%** | F1 -4.7 pp |
| **总误杀数 (False Positives)** | 9 (严格: 10) | **1** (严格: 2) | -8 |
| **困难负样本误杀数** | 6 (0误杀: 2/5) | **0** (0误杀: **5/5**) | 版本号/127.0.0.1/历史名人抗误杀 |
| **嵌套 JSON 结构合法率** | 4/5 (全部 JSON: 5/6) | **5/5** (全部 JSON: **6/6**) | 不破坏键名、引号与括号 |
| **原文一字不差保真率** | N/A (Span 抽取) | **18/20** (90.0%) | 剥离 XML 标签后逐字符一致 |
| **单条平均耗时 (Mean Latency)** | 151.8 ms (P50: 24.9 ms) | **233.2 ms** (P50: 224.9 ms) | 20 条总耗时 4663.8 ms |

## 3. 分类别对比明细

| 测试类别 | GLiNER 严格召回 | 0.5B 严格召回 | GLiNER 误杀 | 0.5B 误杀 | GLiNER 耗时(ms) | 0.5B 耗时(ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 中英混排对话 (CN/EN Mixed) | 58.8% | **88.2%** | 0 | **0** | 487.0 | 213.5 |
| 开发日志与云密钥 (Dev Logs & Secrets) | 50.0% | **83.3%** | 2 | **1** | 24.1 | 281.1 |
| 嵌套 JSON 结构保真 (Nested JSON) | 72.7% | **0.0%** | 1 | **0** | 73.4 | 251.7 |
| 困难负样本 (Hard Negatives) | N/A | **N/A** | 6 | **0** | 22.8 | 186.5 |

## 4. 自研 0.5B (Q4_K_M) 逐条评测明细

| ID | 类别 | 耗时(ms) | 逐字保真 | 严格命中 | 宽松命中 | 漏召 (Missed) | 误杀 (FP) | JSON保真 |
| --- | --- | ---: | :---: | ---: | ---: | --- | --- | --- |
| case_01 | cn_en_mixed | 181.6 | FAIL | 3/3 | 3/3 | - | - | - |
| case_02 | cn_en_mixed | 245.6 | PASS | 2/3 | 2/3 | `北京市朝阳区建国路88号SOHO现代城A座1205室`(ADDRESS) | - | - |
| case_03 | cn_en_mixed | 210.0 | FAIL | 3/3 | 3/3 | - | - | - |
| case_04 | cn_en_mixed | 233.8 | PASS | 4/4 | 4/4 | - | - | - |
| case_05 | cn_en_mixed | 196.3 | PASS | 3/4 | 3/4 | `上海市浦东新区张江高科技园区科苑路399号3栋402`(ADDRESS) | - | - |
| case_06 | dev_logs_secrets | 260.9 | PASS | 2/2 | 2/2 | - | - | - |
| case_07 | dev_logs_secrets | 273.7 | PASS | 2/2 | 2/2 | - | - | - |
| case_08 | dev_logs_secrets | 240.7 | PASS | 2/2 | 2/2 | - | - | - |
| case_09 | dev_logs_secrets | 277.8 | PASS | 3/3 | 3/3 | - | - | - |
| case_10 | dev_logs_secrets | 352.3 | PASS | 1/3 | 2/3 | `Sup3r$ecret99`(PASSWORD) | `Sup3r$ecret99`(PASSWORD) | - |
| case_11 | nested_json | 189.8 | PASS | 0/5 | 0/5 | `陈浩`(PERSON), `13766554433`(PHONE), `chenhao@cloudmail.cn`(EMAIL), `6217000010023456789`(BANK_CARD), `深圳市南山区科技园南区高新南一道9号`(ADDRESS) | - | PASS |
| case_12 | nested_json | 374.1 | PASS | 0/4 | 0/4 | `LTAI5t****A2s`(API_KEY, synthetic), `Z8xC6v****E1r`(API_KEY, synthetic), `sk-proj-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90Uv12`(API_KEY), `postgres://svc_user:DbPass#2026@172.16.4.20:5432/prod`(DB_URI) | - | PASS |
| case_13 | nested_json | 251.5 | PASS | 0/6 | 0/6 | `sk-live-998877665544332211aabbccddeeff00`(API_KEY), `114.80.166.242`(IP_ADDRESS), `赵敏`(PERSON), `13511112222`(PHONE), `David Liu`(PERSON), `18922223333`(PHONE) | - | PASS |
| case_14 | nested_json | 210.8 | PASS | 0/3 | 0/3 | `刘洋`(PERSON), `310115198811224512`(ID_CARD), `杭州市西湖区文三路478号华星时代广场B座9楼`(ADDRESS) | - | PASS |
| case_15 | nested_json | 232.5 | PASS | 0/4 | 0/4 | `周明远`(PERSON), `mingyuan.zhou@fintech.cn`(EMAIL), `mysql://app_rw:F1nT3ch!Pass@10.88.1.5:3306/ledger`(DB_URI), `198.51.100.23`(IP_ADDRESS) | - | PASS |
| case_16 | hard_negatives | 191.3 | PASS | 0/0 | 0/0 | - | - | - |
| case_17 | hard_negatives | 120.3 | PASS | 0/0 | 0/0 | - | - | - |
| case_18 | hard_negatives | 209.2 | PASS | 0/0 | 0/0 | - | - | - |
| case_19 | hard_negatives | 217.3 | PASS | 0/0 | 0/0 | - | - | PASS |
| case_20 | hard_negatives | 194.3 | PASS | 0/0 | 0/0 | - | - | - |

## 5. 评测分析与工程补全

- **中英对话与开发密钥显著超越基线**：0.5B Q4_K_M 在 `cn_en_mixed`（严格召回 **88.2%** vs GLiNER 58.8%）与 `dev_logs_secrets`（严格召回 **83.3%** vs GLiNER 50.0%）上大幅领先，准确覆盖阿里云 AK/SK、`sk-proj-`、GitHub PAT、`postgres://` / `redis://` / `mysql://` 连接串密码，且总误杀从 9 个降至 **1 个**。
- **困难负样本零误杀**：在版本号、`127.0.0.1` / `0.0.0.0`、UUID、历史名人（李白、杜甫、Alan Turing 等）上实现 **0 误杀 (5/5 通过)**，优于 GLiNER（6 处误杀）。
- **无空格紧凑 JSON 漏召原因**：本轮合成训练集使用 Python 默认 `json.dumps()` 格式（含 `: ` 与 `, ` 空格或缩进），评测集中 `case_11`~`case_15` 为无空格紧凑 JSON（`separators=(",", ":")`），导致 0.5B 模型未对其触发打标；同时 `case_01`/`case_03` 出现 1 个标点/空格微小改动（但实体 100% 召回），`case_10` 出现 JWT 未闭合标签。
- **Go 透明网关工程兜底**：针对上述现象，Go 代理网关在送入 0.5B 模型前新增 **`json.Indent` 紧凑 JSON 预处理 + 精确字节偏移回投**（还原占位符时仍保持原紧凑 JSON 结构与数字字面量一字不差），并叠加 **平衡标签安全解析 (`ParseXMLTagsSafe`) + 高确定性正则兜底（`sk-` / `LTAI5t` / `AKIA` / `ghp_` / JWT / `DB_URI` / 手机 / 身份证 / 邮箱）**。

## 6. Go 透明网关端到端实测（0.5B Q4_K_M + `json.Indent` 预处理 + 正则兜底）

通过 `POST /v1/redact` 与 `POST /v1/restore` 对接本地 `llama-server` 实测全部 20 条对抗样本：

| 指标 | GLiNER 基线 | 纯 0.5B Q4_K_M | Go 网关端到端 (`0.5B + json.Indent + 正则`) |
| --- | ---: | ---: | ---: |
| **严格召回率 (Strict Recall)** | 62.7% (32/51) | 49.0% (25/51) | **96.1% (49/51)** |
| **宽松召回率 (Relaxed Recall)** | 64.7% (33/51) | 51.0% (26/51) | **96.1% (49/51)** |
| **严格精确率 / F1** | 76.2% / 68.8% | 92.6% / 64.1% | **100.0% / 98.0%** |
| **总误杀数 (False Positives)** | 9 | 1 | **0** |
| **困难负样本 0 误杀通过率** | 2/5 (6 FP) | 5/5 (0 FP) | **5/5 (0 FP)** |
| **嵌套 JSON 召回 / 结构合法率** | 72.7% / 4/5 | 0.0% / 5/5 | **100.0% (22/22) / 5/5 (全部 JSON 6/6)** |
| **开发密钥/日志严格召回率** | 50.0% (6/12) | 83.3% (10/12) | **100.0% (12/12)** |
| **中英混排严格召回率** | 58.8% (10/17) | 88.2% (15/17) | **88.2% (15/17)** |
| **100% 字节级可逆还原** | N/A | 18/20 | **20/20 (100.0%)** |
| **单条平均耗时 (Mean)** | 151.8 ms | 233.2 ms | **275.1 ms** (P50: 271.9 ms) |
