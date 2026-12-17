# 交付闸门 Deliver Gate

**文件对外发送前的隐私与风险体检。** 扫描 → 生成清单 → 脱敏副本 → 复核。原文件始终只读。

- 版本 0.1.4 · Apache-2.0 · 仅用 Python 标准库（PDF 需可选 `pymupdf`）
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

把 `deliver-gate-0.1.4.zip` 在 QwenPaw 控制台「插件」页上传即可。无需额外依赖。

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
  "staged": 34,
  "replaced": 34,
  "residual_block": 0
}
```

---

## 三个工具

| 工具 | 作用 |
|:--|:--|
| `deliver_gate_scan` | 扫描，返回带位置的清单，不改文件 |
| `deliver_gate_redact` | 在副本上替换，原文件不动，返回残留复核 |
| `deliver_gate_rules` | 查看当前规则层与条数 |

---

## 三层规则：不配置也能用，配了就更准

| 层 | 内容 | 需要配置吗 |
|:--|:--|:--|
| **L1 通用** | 身份证（含校验位）、手机号、银行卡（Luhn）、邮箱、护照类证件号 | 不用，装完即用 |
| **L2 组织** | 客户名/供应商名（词表）、内网地址、内部端口、工号、行内口令 | 可选，填自己的词表 |
| **L3 行业包** | 化工 / 财务 / 教育 / 医疗 / 账号凭据（兑换码等） | 可选，启用哪个加载哪个 |

**默认只开 L1 + L2 + credential**。不配置也永远不会报错，只是能查的东西少一些。

### 配 L2（5 分钟）

编辑 `rules/L2_org.template.json`，把 `entities.customer_names.sample` 换成你自己的客户名。
**示例值全是虚构的**，直接用会误报。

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
| `.docx` | 段落序号 | 标准库解析 |
| `.xlsx` `.xlsm` | `工作表!单元格` | 标准库解析，支持表头语义 |
| `.pdf` | 页号 + 坐标 | 需 `pymupdf`；**扫描件返回 degraded** |
| `.txt` `.md` `.csv` | 行号 | 标准库解析 |
| `.doc` `.xls` `.pptx` | — | 返回 `unsupported` + 提示另存 |

---

## 三种状态，必须分清

| status | 含义 | 你能做什么 |
|:--|:--|:--|
| `ok` | 扫完了 | 看 findings |
| `degraded` | **没扫成**（扫描件 PDF / 解析失败 / 稀疏文本层） | 先 OCR 或换格式；**未检查 ≠ 干净** |
| `unsupported` | 格式不支持 | 另存为 docx/xlsx/pdf |

**`degraded` 不等于干净。** 这是本工具最重要的一条限制：扫描件不做判定，绝不说「没问题」。

`degraded` 的两种细分原因：

| reason | 含义 | 能否直接用 findings |
|:--|:--|:--|
| `no_text_layer` | 整份 PDF 一个字都没有（纯扫描件） | findings 必为空，等于没查 |
| `sparse_text_layer` | 有文字但极稀疏（每页 <50 字符，正文多为图） | **findings 只覆盖文本层部分，图像内容完全未查** |

两种都必须先 OCR 再判定。

---

## 限制（请务必读）

1. **不做 OCR**。扫描版 PDF 返回 `degraded`，不判断内容。
2. **不判断语义**。规则是「形态 + 校验位 + 词表 + 表头语义」，不读上下文含义。
3. **工号为 `confirm` 级**。`PID 23168` 这类数字可能被误标为工号，需人工确认。
4. **L2 词表要自己填**。不填就用不了客户名/供应商名检测。
5. **原文件只读**是硬保证：所有写入都在副本上；但请自行保管好副本目录。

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
