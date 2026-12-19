#!/usr/bin/env python3
"""init_ledger.py — 生成固定结构的 LEDGER.md 骨架（意图编译器 v3.1.4）。

把「账本即续传」的结构从靠模型记，变成靠文件保证。
新回合/新会话只读 LEDGER.md，不考古对话历史。

用法：
    python scripts/init_ledger.py "<原始目标原文>"
    python scripts/init_ledger.py "<原始目标原文>" --steps 6
    python scripts/init_ledger.py "<原始目标原文>" --out artifacts/foo/LEDGER.md
    python scripts/init_ledger.py --help

退出码：0 成功；1 已存在且未 --force；2 参数错误。
只用标准库，不联网，不依赖本地配置。
"""

from __future__ import annotations

import argparse
import re
import sys
import unicodedata
from pathlib import Path

TEMPLATE = """\
# LEDGER

> 由 `scripts/init_ledger.py` 生成。每完成一次「判定」就落盘一次，不要攒到最后。
> 节名固定，勿改：新回合靠节名断点续传。

## 预算
- 步 step：0 / {max_steps}
- 轮 round：0 / {max_rounds}
- 迭代 iter：0 / 2
- 工具调用（估）：0 / {max_calls}
- STOP: false

## 目标（逐字，勿改）
{goal}

## 子目标（失败 / 重试按子目标分别计，禁止跨目标合并）
<!-- 每条：- <子目标名>｜失败 0/2｜重试 0/2｜状态：进行中 -->

## 已完成
<!-- 每条：- ✅ <步骤>：<关键事实>｜证据：<文件路径或命令> -->

## 进行中
<!-- 每条：- ⏳ <步骤>：<当前状态> -->

## 阻塞
<!-- 每条：- ⛔ <步骤>：<错误分类>·<差什么>｜已转向：<哪个方向> -->

## 下一步
<!-- 一条。新回合只做这一条。 -->

## 新学到的
<!-- 只记意外且对未来有用的：坑、有效调用姿势、环境怪癖。下回合开工先读这节。 -->
"""

SLUG_STRIP = re.compile(r"[^0-9A-Za-z\u4e00-\u9fff-]+")
SLUG_COLLAPSE = re.compile(r"-{2,}")


def make_slug(goal: str, limit: int = 24) -> str:
    """从目标生成安全目录名。保留中文与字母数字，其它折成 -。"""
    text = unicodedata.normalize("NFKC", goal).strip()
    text = SLUG_STRIP.sub("-", text)
    text = SLUG_COLLAPSE.sub("-", text).strip("-")
    return (text[:limit] or "task").lower()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="init_ledger.py",
        description="生成固定结构的 LEDGER.md 骨架（意图编译器 v3.1.4）",
    )
    p.add_argument("goal", help="用户原始目标，逐字传入，不要自己改写")
    p.add_argument("--steps", type=int, default=5, help="编译出的原子步骤数 N（默认 5）")
    p.add_argument("--budget-rounds", type=int, default=None, help="轮上限 M（默认 N×3）")
    p.add_argument("--budget-calls", type=int, default=None, help="工具调用预算 K（默认 N×2）")
    p.add_argument("--slug", default=None, help="artifacts 子目录名（默认由目标生成）")
    p.add_argument("--out", default=None, help="显式输出路径")
    p.add_argument("--force", action="store_true", help="覆盖已存在文件")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    goal = args.goal.strip()
    if not goal:
        print("error: 目标不能为空", file=sys.stderr)
        return 2
    if args.steps < 1:
        print("error: --steps 必须 ≥ 1", file=sys.stderr)
        return 2

    n = args.steps
    m = args.budget_rounds if args.budget_rounds is not None else n * 3
    k = args.budget_calls if args.budget_calls is not None else n * 2
    if m < 1 or k < 1:
        print("error: 预算上限必须 ≥ 1", file=sys.stderr)
        return 2

    if args.out:
        out = Path(args.out).expanduser().resolve()
    else:
        slug = args.slug or make_slug(goal)
        out = (Path.cwd() / "artifacts" / slug / "LEDGER.md").resolve()

    if out.exists() and not args.force:
        print(f"error: 已存在 {out}，未覆盖（--force 可覆盖）", file=sys.stderr)
        return 1

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        TEMPLATE.format(max_steps=n, max_rounds=m, max_calls=k, goal=goal),
        encoding="utf-8",
    )

    print(f"已写入 {out}")
    print(f"预算：{n} 步 / {m} 轮 / iter 2 / 约 {k} 次调用")
    return 0


if __name__ == "__main__":
    sys.exit(main())
