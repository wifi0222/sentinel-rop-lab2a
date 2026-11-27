# 实验 2A：基于栈溢出的 ROP 利用

《软件与系统安全》实验 2A 的完整交付物：6 个基础 ROP 目标 + 1 个高级 ret2dlresolve 目标
（自动与手工两种实现），全部带可执行利用脚本、可复现环境与自动化验证。

## 目录

| 路径 | 内容 |
|---|---|
| `bin/` | 7 个目标 ELF、`libc.so.6`、`ld-linux.so.2`、`SHA256SUMS` |
| `src/basic/` | ret2text / ret2shellcode / ret2syscall / ret2libc1-3 |
| `src/advanced/` | ret2dlresolve（2015-XDCTF-pwn200，自动 + 手工）、ret2csu（64 位）、SROP |
| `src/common/` | 常量（`targets.py`）与 pwntools 封装（`pwnkit.py`） |
| `src/verify/` | Qiling 用户态仿真验证框架 |
| `src/run_all.py` | 原生 Linux 一键验证 |
| `tools/` | ELF 分析、图表/报告/视频/打包脚本 |
| `env/` | Dockerfile、rootfs 构建、原生环境安装 |
| `docs/` | `report.docx` / `report.pdf` / `play.mp4` / `slides.pptx` |
| `evidence/` | checksec 分析、反汇编、运行记录、截图 |

## 快速开始

```bash
# 1) 原生 32 位环境（真实内核，推荐）
docker compose -f env/docker-compose.yml run --rm lab2a python3 src/run_all.py
#    或已装 32 位运行时的 Linux：
python3 src/run_all.py

# 2) 无 Linux 宿主：仿真验证
python3 env/make_rootfs.py          # 下载 Ubuntu 16.04 i386 rootfs（约 140 MB）
python3 src/verify/verify_all.py    # 八个 32 位用例全部执行并断言
python3 env/make_rootfs.py --arch amd64
python3 src/verify/verify_ret2csu.py  # 64 位 ret2csu
python3 src/verify/verify_srop.py     # 32 位 SROP
python3 src/verify/verify_libc.py     # libc 版本匹配实验

# 3) 单题
python3 src/basic/ret2text.py
python3 src/basic/ret2libc3.py --payload-out /tmp/stage1.bin
python3 src/basic/ret2text.py --remote 127.0.0.1:9999
```

## 文档与提交

- 报告：`docs/report.pdf`（源文件 `docs/report.docx`，生成脚本 `tools/build_report.py`）
- 答辩 slides：`docs/slides.pptx`（12 页，`python tools/build_slides.py`）
- libc 版本实验：`python src/verify/verify_libc.py`（输出 `evidence/transcripts/libc_matching.txt`）
- 视频：`docs/play.mp4`（由真实运行记录生成；有 Linux 主机时可用
  `tools/record_demo.sh` + asciinema 重新录制）
- 打包：编辑 `student.json` 后执行 `python tools/pack.py`，产物在 `submission/`

## 持续集成

`.github/workflows/verify.yml` 会在 push 时跑两组任务：原生 32 位环境
（`src/run_all.py`，用仓库自带的 `ld-2.23` 适配 runner 的新 glibc）和 Qiling 仿真
（`src/verify/verify_all.py`）。

## 说明

- 所有目标地址、libc 偏移均由 `tools/elfkit.py` 从 `bin/` 中的二进制直接解析，
  并由 `src/common/targets.py::assert_target()` 在运行时校验；
- 仿真验证只在 `system()` 的 fork 处以等价 `execve` 代替，其余指令（含
  shellcode、gadget、`int 0x80`）均在仿真 CPU 上真实执行；
- 原生环境（Docker）不依赖仿真，可用于最终录屏与答辩演示。
