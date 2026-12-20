# 交付闸门 Deliver Gate

**文件对外发送前的隐私与风险体检。** 扫描 → 生成清单 → 脱敏副本 → 复核。原文件始终只读。

- 版本 0.1.5 · Apache-2.0 · 仅用 Python 标准库（PDF 需可选 `pymupdf`）
- 不联网、不上传任何数据、不写死路径

---

## 为什么需要它

你准备把一份文件发给公司外的人。里面有身份证号、手机号，可能还有客户名单、成本、内网地址。
**发出去收不回来。**

现在只能靠人一行行看。看漏一次就是一次外泄。

交付闸门把这一步变成一条命令：给出文件 → 出一张「哪里有问题、什么问题、怎么改」的清单 → 生成脱敏副本。你怎么改都行，原文件一个字不动。

---

## 5 分钟上手

### 1. 装

把 `deliver-gate-0.1.5.zip` 在 QwenPaw 控制台「插件」页上传即可。无需额外依赖。

**检查 PDF 才需要额外装一个包**（不装也能用，只是 PDF 会返回 `degraded`）：

```
pip install pymupdf
```

### 2. 跑

对 Agent 说一句话就行：

> 帮我把这份报表查一下，我要发供应商

Agent 会调用 `deliver_gate_scan`，返回 JSON：

```json
{
  "status": "ok",
  "format": "xlsx",
  "blocks": 103,
  "counts": {"block": 34, "warn": 1},
  "findings": [
    {"loc": "UserList!E3",  "rule": "credential_by_header", "level": "block", "hit": "口令值"},
    {"loc": "UserList!G3",  "rule": "redeem_code",          "level": "block", "hit": "兑换码"},
    {"loc": "UserList!A18", "rule": "internal_hosts",       "level": "warn",  "hit": "192.168.x.x"}
  ]
}
```

### 3. 脱敏

> 生成一份能发出去的副本

Agent 调用 `deliver_gate_redact`，返回副本路径、替换条数、残留下限：

```json
{
  "status": "ok",
  "redacted_copy": ".../report_redacted.xlsx",
  "original_untouched": true,
  "deliverable": true,
  "staged": 34,
  "replaced": 34,
  "residual_total": 0,
  "residual_block": 0,
  "verify_status": "ok"
}
```

**v0.1.5 起脱敏 fail-closed**：复核仍有残留、或复核不是 `ok`（含含图片未 OCR 的 docx、稀疏文本层 PDF）、或根本没能替换 -> `status="blocked"`、`deliverable=false`，不会把带残留副本说成可交付。

---

## 四个工具

| 工具 | 作用 |
|:--|:--|
| `deliver_gate_scan` | 扫描，返回带位置的清单，不改文件 |
| `deliver_gate_redact` | 在副本上替换，原文件不动，返回残留复核（blocked = 不可交付） |
| `deliver_gate_rules` | 查看当前规则层与条数（含当前 L2 来源文件） |
| `deliver_gate_sync_l2` | 离线从本地 CSV/JSON 资产台账生成/更新 `L2_org.json` 名单词表（默认 dry_run） |

---

## 三层规则：不配置也能用，配了就更准

| 层 | 内容 | 需要配置吗 |
|:--|:--|:--|
| **L1 通用** | 身份证（含校验位）、手机号、银行卡（Luhn）、邮箱、护照类证件号 | 不用，装完即用 |
| **L2 组织** | 客户名/供应商名/项目代号（词表）、内网地址、内部端口、工号、行内口令 | 可选，填自己的词表 |
| **L3 行业包** | 化工 / 财务 / 教育 / 医疗 / 账号凭据（兑换码等） | 可选，启用哪个加载哪个 |

**默认只开 L1 + L2 + credential**。不配置也永远不会报错，只是能查的东西少一些。

### 配 L2（5 分钟）

复制 `rules/L2_org.template.json` 为同目录 `rules/L2_org.json`（加载器**优先读 `L2_org.json`**，没有才回退模板），把 `entities` 下名单型实体的 `sample`/`aliases` 换成自己的客户名、供应商名、项目代号。**示例值全是虚构的**，直接用会误报。

也可离线从资产台账同步（不联网）：

```bash
python plugin.py l2-sync inventory.csv --out-dir rules --dry-run   # 先预览
python plugin.py l2-sync inventory.csv --out-dir rules            # 写入 L2_org.json
```

CSV 两列 `type,name`（可选第三列 `aliases|用竖线分隔`），type 支持 `customer_names` / `supplier_names` / `project_codes`（也认 `客户` / `供应商` / `项目`）；JSON 样例见 `rules/inventory.example.json`。工具版 `deliver_gate_sync_l2` 默认 `dry_run=true`。

### 误报白名单（可选）

把确认为误报的命中值写进 `rules/allowlist.json`（可从 `allowlist.example.json` 复制）：

```json
{"values": ["202612180001"], "patterns": ["^ORD-\\d{10}$"]}
```

`values` 精确匹配命中原文，`patterns` 对命中原文做 `fullmatch`。只放确认的误报，不要写宽泛正则（会把真泄露一起放走）。

### 开 L3 行业包

在调用时传 `packs`：

```
deliver_gate_scan(path="...", packs="L2,credential,finance")
```

---

## 三级处理

| 级别 | 含义 | 默认动作 |
|:--|:--|:--|
| `block` | 必须脱敏才能发 | 自动替换为占位符 |
| `warn` | 泄露会损失商业利益 | 只标注，由人决定 |
| `confirm` | 需要人判断 | 只标注 |

**宁多报不漏报**：先标出来让人放行，比漏掉一个身份证号安全。

---

## 支持的文件

| 格式 | 位置粒度 | 备注 |
|:--|:--|:--|
| `.docx` | `P#`（正文）/ `页眉1!P#` / `页脚1!P#` / `批注!P#` / `脚注!P#` / `尾注!P#` | 标准库解析；**含内嵌图片返回 degraded（图片文字未 OCR）** |
| `.xlsx` `.xlsm` | `工作表!单元格`、`工作表!批注@单元格` | 标准库解析；支持 sharedStrings 与 inlineStr、隐藏工作表、批注/线程批注；1~2 列窄表与 1 列名单也能扫 |
| `.pdf` | 页号 + 坐标 | 需 `pymupdf`；**扫描件/稀疏文本层返回 degraded** |
| `.txt` `.md` `.csv` | 行号 | 标准库解析 |
| `.pptx` | `S#`（页） | 扫描支持；**脱敏不支持（有命中时返回 blocked）** |
| `.doc` `.xls` | — | 返回 `unsupported` + 提示另存 |

---

## 三种状态，必须分清

| status | 含义 | 你能做什么 |
|:--|:--|:--|
| `ok` | 扫完了 | 看 findings |
| `degraded` | **没扫成或不完整**（扫描件 PDF / 解析失败 / 稀疏文本层 / docx 含图片未 OCR / xlsx 无块） | 先 OCR、删图或换格式；**未检查 ≠ 干净** |
| `unsupported` | 格式不支持 | 另存为 docx/xlsx/pdf |

**`degraded` 不等于干净。** 这是本工具最重要的一条限制：扫描件不做判定，绝不说「没问题」。

`degraded` 的两种细分原因：

| reason | 含义 | 能否直接用 findings |
|:--|:--|:--|
| `no_text_layer` | 整份 PDF 一个字都没有（纯扫描件） | findings 必为空，等于没查 |
| `sparse_text_layer` | 有文字但极稀疏（每页 <50 字符，正文多为图） | **findings 只覆盖文本层部分，图像内容完全未查** |

两种都必须先 OCR 再判定。v0.1.5 新增 `embedded_images_unscanned`（docx 含图片）与 `no_blocks_parsed`（xlsx 无块），同样属 `degraded`。

### 脱敏返回的 status

| status | 含义 |
|:--|:--|
| `ok` | 替换完成且复核 `ok`、残留 0；`deliverable=true` |
| `blocked` | 复核有残留 / 复核 `degraded`（如图片未 OCR）/ 无有效替换 / 格式不支持脱敏（如 pptx）；`deliverable=false`，**不要交付** |
| `error` `unsupported` | 源文件不存在 / 格式不支持扫描 |

---

## 限制（请务必读）

1. **不做 OCR**。扫描版 PDF 返回 `degraded`；docx 只要含 `word/media/*` 图片就返回 `degraded`（即便图片只是 logo），宁可拦住让人确认。图片文字需自行 OCR。
2. **不判断语义**。规则是「形态 + 校验位 + 词表 + 表头语义」，不读上下文含义。
3. **工号为 `confirm` 级**。`PID 23168` 这类数字可能被误标为工号，需人工确认；误报可用 `allowlist.json` 精确豁免。
4. **L2 词表要自己填**。不填只能用内网地址/端口/工号/口令等 regex 规则；客户名/供应商名/项目代号需在 `L2_org.json` 填名单（或 `deliver_gate_sync_l2` 同步）。
5. **原文件只读**是硬保证：所有写入都在副本上；但请自行保管好副本目录。
6. **未覆盖**：xlsx 内嵌图片/图表、批注图片、旧版批注盒、docx 文本框内嵌对象等不含 `<w:t>` 的内容不扫描；pptx 上传脱敏不支持，只做扫描。

---

## 设计原则（给愿意看源码的人）

| 原则 | 落地 |
|:--|:--|
| 原文件只读 | 全部写入在副本；返回 `original_untouched: true` |
| 位置可回指 | 每条命中带 `段落/单元格/页+坐标` |
| 校验位而非正则 | 身份证 18 位校验、银行卡 Luhn |
| 降级如实标注 | 扫描件返回 `degraded` + 原因 + 建议 |
| 不写死路径 | `qwenpaw.constant.WORKING_DIR` + 环境变量兜底 |
| 规则外置 | 三层 JSON，增删规则不改代码 |

---

## 许可证

Apache License 2.0


---

## 命令行用法（不装插件也能跑）

```bash
python plugin.py deps
python plugin.py rules
python plugin.py scan  "C:/path/report.xlsx"
python plugin.py redact "C:/path/report.xlsx" --out-dir "C:/tmp/out"
python plugin.py scan  "C:/path/a.pdf" --packs "L2,credential,finance"
python plugin.py l2-sync "C:/path/inventory.csv" --out-dir "C:/path/plugin/rules" --dry-run
```

| 退出码 | 含义 |
|:--:|:--|
| 0 | 执行完成（结果 JSON 在 stdout，内部可能带 `status=degraded`） |
| 2 | 参数错误 |
| 3 | 运行异常（JSON 里带 `reason`） |

**进度提示**：扫描/脱敏本身很快（318 MB 的 docx 约 0.11 秒），一般不需要进度条；
大文件走 CLI 更好——进程退出即释放内存，不占用 Agent 进程。


---

## 规则写坏了会怎样

如果你自己改 `rules/*.json` 时把某个 `pattern` 写错（比如少一个括号），**扫描不会崩**：

- 该条规则会被跳过
- 结果里会多出两个字段：

```json
"rules_invalid": ["broken_rule"],
"warn_rules_invalid": "以下规则的正则写错已跳过，本次扫描未应用它们：broken_rule —— 请检查规则文件"
```

**看到 `rules_invalid` 非空，一定要修规则再重跑** —— 那条规则这次等于没生效。


---

## v0.1.5 变更摘要

- **脱敏 fail-closed**：`residual_total` 取代只报 `residual_block`；任何残留 / 复核 `degraded` / 无有效替换 / 格式不支持 -> `status=blocked`, `deliverable=false`；PDF 无替换不再复制原文冒充副本。
- **L2 名单实体修复**：v0.1.4 `load_rules` 只加载带 `pattern` 的实体，`customer_names` / `supplier_names` / `project_codes` 从未生效；v0.1.5 自动把 `sample`/`aliases` 展开为词表规则，并支持 `rules/L2_org.json` 覆盖模板。
- **xlsx 补洞**：inlineStr 单元格、1~2 列窄表/1 列名单、批注与线程批注、隐藏表名映射；xlsx 无块返回 `degraded`。
- **docx 补洞**：页眉/页脚/批注/脚注/尾注纳入扫描与脱敏；含图片返回 `degraded: embedded_images_unscanned`。
- **误报白名单**：`rules/allowlist.json` 的 `values` / `patterns`（fullmatch）。
- **离线 L2 同步**：新增工具 `deliver_gate_sync_l2` 与 CLI `l2-sync`（默认 dry_run）。
- 文档与模板：删除不存在的 `dry_run` 参数说明；新增 `allowlist.example.json` / `inventory.example.json`。
