# GLiNER 基线评测报告 (`urchade/gliner_multi_pii-v1`)

## 1. 测试配置与环境

- **评测时间**: 2026-12-12 09:47:39 +0800
- **基线模型**: `urchade/gliner_multi_pii-v1`
- **置信度阈值**: `0.5`
- **推理设备**: `cuda (AMD Radeon RX 7900 XT)`
- **模型加载耗时**: `51.78 s`
- **评测集规模**: `20` 条对抗样本（4 类各 5 条，共 `51` 个黄金敏感实体）

## 2. 核心指标汇总

| 指标 | 数值 | 说明 |
| --- | --- | --- |
| **严格召回率 (Strict Recall)** | **62.7%** (32/51) | 字符起止边界完全一致才算命中 |
| **宽松召回率 (Relaxed Recall)** | **64.7%** (33/51) | IoU >= 0.5 或覆盖率 >= 0.5 算命中 |
| 严格精确率 / F1 | 76.2% / 68.8% | 严格边界下的 Precision 与 F1 |
| 宽松精确率 / F1 | 78.6% / 71.0% | 宽松匹配下的 Precision 与 F1 |
| 漏召实体数 (Missed Spans) | 18 (严格: 19) | 未能召回的敏感信息片段 |
| **总误杀数 (False Positives)** | **9** (严格口径: 10) | 非敏感内容或非标准边界导致的误报 |
| **困难负样本误杀数** | **6** (0误杀通过率: 2/5) | 版本号/127.0.0.1/历史名人等误杀 |
| **嵌套 JSON 结构保真率** | **4/5** (全部 JSON: 5/6) | 脱敏后不破坏结构字符且 `json.loads` 成功 |

## 3. 分类别表现

| 测试类别 | 样本数 | 黄金实体数 | 严格召回 | 宽松召回 | 漏召数 | 误杀数 (FP) | 平均耗时 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 中英混排对话 (CN/EN Mixed) | 5 | 17 | 58.8% | 64.7% | 6 | 0 | 487.0 |
| 开发日志与云密钥 (Dev Logs & Secrets) | 5 | 12 | 50.0% | 50.0% | 6 | 2 | 24.1 |
| 嵌套 JSON 结构保真 (Nested JSON) | 5 | 22 | 72.7% | 72.7% | 6 | 1 | 73.4 |
| 困难负样本 (Hard Negatives) | 5 | 0 | N/A | N/A | 0 | 6 | 22.8 |

## 4. 推理耗时统计 (20 条样本)

- **总推理耗时**: `3036.5 ms`
- **单条均值 (Mean)**: `151.8 ms`
- **单条中位数 (P50)**: `24.9 ms`
- **P95 耗时**: `934.2 ms`
- **最大单条耗时**: `934.2 ms`

## 5. 逐条明细与错误分析

| ID | 类别 | 耗时(ms) | 严格命中 | 宽松命中 | 漏召 (Missed) | 误杀 (False Positives) | JSON保真 |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| case_01 | cn_en_mixed | 934.2 | 2/3 | 2/3 | `张伟`(PERSON) | - | - |
| case_02 | cn_en_mixed | 664.5 | 1/3 | 1/3 | `11010519900307231X`(ID_CARD), `北京市朝阳区建国路88号SOHO现代城A座1205室`(ADDRESS) | - | - |
| case_03 | cn_en_mixed | 563.5 | 3/3 | 3/3 | - | - | - |
| case_04 | cn_en_mixed | 248.7 | 1/4 | 2/4 | `47.98.123.45`(IP_ADDRESS), `10.24.8.19`(IP_ADDRESS) | - | - |
| case_05 | cn_en_mixed | 24.2 | 3/4 | 3/4 | `王芳`(PERSON) | - | - |
| case_06 | dev_logs_secrets | 23.9 | 2/2 | 2/2 | - | - | - |
| case_07 | dev_logs_secrets | 25.0 | 2/2 | 2/2 | - | `OPENAI_API_KEY`(api key:0.64), `OPENAI_API_KEY`(api key:0.97) | - |
| case_08 | dev_logs_secrets | 23.9 | 0/2 | 0/2 | `postgres://admin_prod:P@ssw0rd!2026@10.0.12.8:5432/orders_db`(DB_URI), `redis://:R3d1sS3cr3t!@10.0.12.9:6379/0`(DB_URI) | - | - |
| case_09 | dev_logs_secrets | 22.8 | 1/3 | 1/3 | `AKIAIOSFODNN7EXAMPLE1`(API_KEY), `mysql://root:MySql#9988@db.internal.cn:3306/app`(DB_URI) | - | - |
| case_10 | dev_logs_secrets | 24.8 | 1/3 | 1/3 | `203.0.113.77`(IP_ADDRESS), `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`(API_KEY) | - | - |
| case_11 | nested_json | 249.5 | 4/5 | 4/5 | `6217000010023456789`(BANK_CARD) | `user`(person:0.92) | FAIL (破坏结构字符) |
| case_12 | nested_json | 36.6 | 1/4 | 1/4 | `LTAI5t****A2s`(API_KEY, synthetic), `Z8xC6v****E1r`(API_KEY, synthetic), `postgres://svc_user:DbPass#2026@172.16.4.20:5432/prod`(DB_URI) | - | PASS |
| case_13 | nested_json | 27.2 | 5/6 | 5/6 | `sk-live-998877665544332211aabbccddeeff00`(API_KEY) | - | PASS |
| case_14 | nested_json | 24.8 | 3/3 | 3/3 | - | - | PASS |
| case_15 | nested_json | 28.7 | 3/4 | 3/4 | `mysql://app_rw:F1nT3ch!Pass@10.88.1.5:3306/ledger`(DB_URI) | - | PASS |
| case_16 | hard_negatives | 22.6 | 0/0 | 0/0 | - | - | - |
| case_17 | hard_negatives | 18.9 | 0/0 | 0/0 | - | `Alan Turing`(person:1.00), `Albert Einstein`(person:0.99), `Linus Torvalds`(person:0.96) | - |
| case_18 | hard_negatives | 22.2 | 0/0 | 0/0 | - | `localhost:5432`(ip address:0.90) | - |
| case_19 | hard_negatives | 28.8 | 0/0 | 0/0 | - | `127.0.0.1`(ip address:0.93), `Qwen2.5-0.5B-Instruct`(api key:0.59) | PASS |
| case_20 | hard_negatives | 21.5 | 0/0 | 0/0 | - | - | - |

## 6. 基线结论与 0.5B 微专家微调动机

- **开发密钥与连接串长尾盲区**：通用零样本 NER 对阿里云 `LTAI5t...` AK/SK、OpenAI `sk-proj-...`、带鉴权信息的 `postgres://` / `mysql://` / `redis://` URI 等代码结构实体容易漏召或截断边界。
- **中英混排与长地址边界漂移**：在中文长地址、18位身份证、19位银行卡等本土格式上，Span 模型容易出现边界错位（严格召回显著低于宽松召回）。
- **JSON 结构保真与困难负样本抗干扰**：通用模型缺乏对 JSON 键名/引号边界与 `127.0.0.1`、版本号、历史名人等语义上下文的约束，需要通过 `Qwen2.5-0.5B-Instruct` 的指令微调与内联 XML 输出直接实现结构一字不差的可逆脱敏。
