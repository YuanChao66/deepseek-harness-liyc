# 领域文档

[English](domain.md) | 中文

工程 skill 在探索代码库时如何使用本仓库的领域文档。

## 布局

本仓库是**单上下文**：根目录有一份共享的 `GLOSSARY.md`，架构决策位于 `docs/adr/`。

## 探索前先读这些

- 根目录的 **`GLOSSARY.md`**，或
- 如果存在根目录的 **`GLOSSARY-MAP.md`**：它指向每个上下文各自的 `GLOSSARY.md`。读取与主题相关的每一份。
- **`docs/adr/`**：读取涉及你即将改动区域的 ADR。在多上下文仓库中，还要检查 `src/<context>/docs/adr/` 下的上下文级决策。

如果这些文件不存在，**静默继续**。不要标记它们缺失，也不要主动建议创建它们。`/domain-modeling` skill（通过 `/grill-with-docs` 和 `/improve-codebase-architecture` 到达）会在术语或决策真正确定时按需创建它们。

## 文件结构

单上下文仓库（大多数仓库）：

```
/
├── GLOSSARY.md
├── docs/adr/
│   ├── 0001-event-sourced-orders.md
│   └── 0002-postgres-for-write-model.md
└── src/
```

多上下文仓库（根目录存在 `GLOSSARY-MAP.md`）：

```
/
├── GLOSSARY-MAP.md
├── docs/adr/                          ← system-wide decisions
└── src/
    ├── ordering/
    │   ├── GLOSSARY.md
    │   └── docs/adr/                  ← context-specific decisions
    └── billing/
        ├── GLOSSARY.md
        └── docs/adr/
```

## 使用术语表中的词汇

当你的输出提到某个领域概念（在 issue 标题、重构提案、假设、测试名称中），使用 `GLOSSARY.md` 中定义的术语。不要漂移到术语表明确避免的同义词。

如果你需要的概念还不在术语表中，这是一个信号：要么你在发明项目不使用的语言（重新考虑），要么存在真实缺口（记下来交给 `/domain-modeling`）。

## 标记 ADR 冲突

如果你的输出与现有 ADR 矛盾，明确提出来，而不是静默覆盖：

> _与 ADR-0007（event-sourced orders）矛盾，但值得重新开启，因为…_
