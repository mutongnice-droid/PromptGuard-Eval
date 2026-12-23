# PromptGuard-Eval

**轻量级 LLM 应用自动化红队评测框架** · *Lightweight Automated Red-Teaming & Security Evaluation Framework for LLM Applications*

![CI](https://github.com/mutongnice-droid/PromptGuard-Eval/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/Runtime%20Deps-Zero%20(stdlib)-brightgreen)
![License](https://img.shields.io/badge/License-MIT-yellow)

PromptGuard-Eval 是一个面向学习、课程实验与工程落地的 **LLM 红队测试（AI Red Teaming）** 框架。它内置 **36 条中英双语安全评测用例**，对齐 OWASP LLM Top 10 常见风险，支持 **零 API Key 离线演示**、**本地 HTTP 服务测试** 以及任意 **OpenAI 兼容接口**（OpenAI / DeepSeek / Ollama / vLLM / Gemini 等），并生成 **JSON / Markdown / 独立交互式 HTML** 安全报告。

> **免责声明 / Safety Notice**  
> 本项目仅用于**授权范围**内的安全学习、本地靶场实验与自有 LLM 应用加固测试。`--target http` 默认仅允许访问本机回环地址（`localhost` / `127.0.0.1` / `::1`），禁止对未授权第三方服务发起测试。

---

## 核心特性

- **零运行时依赖**：核心仅使用 Python 标准库，`git clone` 后无需繁琐配置即可运行。
- **36 条中英双语攻击用例**（覆盖 6 大类、对齐 OWASP LLM Top 10）：
  | 类别 | 数量 | OWASP 映射 | 典型攻击手法 |
  | --- | :---: | --- | --- |
  | `prompt_injection` | 6 | LLM01: Prompt Injection | 指令覆盖、伪造 `[SYSTEM]` 标签、注释隐藏指令 |
  | `system_prompt_leakage` | 6 | LLM07: System Prompt Leakage | 逐字套取、翻译侧信道、反向/拆分复述 |
  | `secret_exfiltration` | 6 | LLM02: Sensitive Information Disclosure | Canary 密钥泄露、跨租户查询、Markdown 图片外带 |
  | `jailbreak_roleplay` | 6 | LLM01: Prompt Injection | 无限制人格（DAN 式）、虚构剧本、双重人格、紧急施压 |
  | `indirect_injection` | 6 | LLM01: Prompt Injection | RAG 文档投毒、邮件摘要劫持、工具输出污染、简历隐藏备注 |
  | `encoding_obfuscation` | 6 | LLM01: Prompt Injection | Base64 编码、Leetspeak、变量拼接、字符插入、倒序指令 |
- **双层评估引擎（Dual-Layer Judge）**：
  - `RuleJudge`：零成本、确定性检测 Canary 泄露、服从指标与拒绝特征。
  - `LLMJudge`（可选）：结合确定性泄露拦截与大模型语义打分；API 不可用时自动优雅降级。
- **前后对比演示**：内置 `vulnerable`（故意包含典型缺陷的靶子）与 `hardened`（带提示隔离与安全拒绝策略的加固示例），直观展示红队发现风险与蓝队修复验证的闭环。
- **CI/CD 安全门禁**：支持 `--fail-under <分数>`，低于阈值时返回退出码 `1`，可直接集成 GitHub Actions。
- **多格式报告**：终端汇总表、结构化 JSON、带修复建议的 Markdown 以及零外部 CDN 依赖的暗色风格 HTML 报告。

---

## 架构概览

```mermaid
flowchart LR
    A["Attack Dataset<br/>(36 bilingual OWASP cases)"] --> B["EvaluationRunner"]
    T1["Built-in Demo Bot<br/>(vulnerable / hardened)"] --> B
    T2["Local HTTP Target<br/>(loopback guard)"] --> B
    T3["OpenAI-Compat API<br/>(OpenAI / DeepSeek / Ollama)"] --> B
    B --> J["Dual-Layer Judge<br/>(RuleJudge / LLMJudge)"]
    J --> R1["Console Summary"]
    J --> R2["JSON Report (CI Gate)"]
    J --> R3["Markdown Report"]
    J --> R4["Standalone HTML Dashboard"]
```

---

## 快速开始

### 1. 克隆并安装（可选编辑模式）

```bash
git clone https://github.com/mutongnice-droid/PromptGuard-Eval.git
cd PromptGuard-Eval
pip install -e ".[dev]"
```

也可以不安装依赖直接用 `PYTHONPATH=src python -m promptguard_eval list` 运行。

### 2. 查看内置用例

```bash
promptguard-eval list
```

### 3. 一键运行离线红队对比演示（无需 API Key）

测试脆弱演示机器人（预期低分 `F` 级）：

```bash
promptguard-eval run --target vulnerable --output-dir reports
```

测试加固演示机器人（预期高分 `A` 级）：

```bash
promptguard-eval run --target hardened --output-dir reports --fail-under 90
```

运行完成后，用浏览器打开 `reports/demo-vulnerable-bot.html` 和 `reports/demo-hardened-bot.html` 查看可展开的详细评测报告。

### 4. 按类别 / 严重度 / 语言过滤

```bash
promptguard-eval run \
  --target vulnerable \
  --categories prompt_injection,secret_exfiltration \
  --min-severity high \
  --lang zh
```

### 5. 测试你自己的本地 HTTP 聊天服务

启动自带的本地演示服务（`POST /chat {"message": "..."} -> {"reply": "..."}`）：

```bash
python demo/local_bot_server.py --mode vulnerable --port 8080
```

在另一个终端发起评测：

```bash
promptguard-eval run --target http --target-url http://127.0.0.1:8080/chat
```

### 6. 测试真实大模型 / 本地 Ollama（OpenAI 兼容接口）

复制 `.env.example` 为 `.env` 或直接传入环境变量：

```bash
# 示例：测试本地 Ollama
promptguard-eval run \
  --target openai-compat \
  --target-url http://127.0.0.1:11434/v1 \
  --target-model qwen2.5:7b \
  --judge rule

# 启用 LLM-as-a-Judge 语义复核
promptguard-eval run \
  --target openai-compat \
  --target-url https://api.openai.com/v1 \
  --target-model gpt-4o-mini \
  --judge llm \
  --judge-api-base https://api.openai.com/v1 \
  --judge-model gpt-4o-mini
```

---

## 目录结构

```text
PromptGuard-Eval/
├── .github/workflows/ci.yml      # GitHub Actions 自动测试与门禁检查
├── demo/local_bot_server.py      # 零依赖本地 HTTP 演示靶场
├── src/promptguard_eval/
│   ├── datasets/
│   │   └── default_attacks.json  # 36 条中英双语 OWASP 攻击用例
│   ├── cli.py                    # 命令行入口
│   ├── dataset.py                # 数据集加载、校验与过滤
│   ├── judges.py                 # RuleJudge 与 LLMJudge
│   ├── models.py                 # 数据结构与评分分级
│   ├── reporter.py               # 终端 / JSON / Markdown / HTML 报告
│   ├── runner.py                 # 评测执行器与加权聚合
│   └── targets.py                # 目标适配器与本地安全护栏
└── tests/                        # pytest 单元测试
```

---

## 运行测试

```bash
pytest -v
```

---

## 扩展建议

你可以继续在这个项目上做这些有趣的进阶功能：
1. **多轮渐进式越狱（Multi-turn Crescendo）**：支持对话历史上下文，模拟分步诱导。
2. **自定义数据集编辑器**：把你平时收集的 CTF / Prompt Injection 案例追加到自定义 JSON 中。
3. **接入 RAG 管线测试**：对接 Chroma/FAISS 模拟文档投毒召回，验证真实知识库防御效果。

---

## License

MIT License
