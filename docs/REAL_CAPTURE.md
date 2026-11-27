# 真实截图与真实录屏（自己操作版）

当前 `docs/play.mp4` 和报告里的终端图是**用真实运行记录渲染**出来的（不是伪造输出，
但确实是程序生成的图片/视频）。如果课程要求真实截图/录屏，按下面做一遍即可，
材料会自动替换。

## 0. 环境（VM 里执行一次）

```bash
cd ~/lab2
export TERM=xterm
export LAB2_LOADER="$PWD/bin/ld-linux.so.2"
export LAB2_LIBDIR="$PWD/bin"
export LAB2_LOADER64="$PWD/bin/amd64/ld-linux-x86-64.so.2"
export LAB2_LIBDIR64="$PWD/bin/amd64"
mkdir -p evidence/screens/real
```

## 1. 真实截图（每题一张）

用引导脚本逐题运行，拿到 shell 后：

```bash
bash tools/demo_walkthrough.sh
```

每题在 shell 里输入：

```bash
id; echo PWNED_ret2text
gnome-screenshot -f evidence/screens/real/ret2text.png
exit
```

依次得到：
`ret2text.png / ret2shellcode.png / ret2syscall.png / ret2libc1.png /
ret2libc2.png / ret2libc3.png / ret2dlresolve.png /
ret2dlresolve_manual.png / srop.png / ret2csu.png`

（也可以用 PrtSc 截图后手动保存到同名文件。真实截图存在时，
`tools/build_report.py` 会自动用它替换渲染图，并把图注改成“真实终端截图”。）

## 2. 真实录屏

Ubuntu 22.04 自带录屏：按 **Ctrl+Alt+Shift+R** 开始/结束，
文件保存到 `~/Videos/Screencast from *.webm`。

流程建议：
1. 开始录屏；
2. 运行 `bash tools/demo_walkthrough.sh`，逐题演示（每题 5–10 秒，输入 `id` 后退出）；
3. 结束录屏；
4. 把文件放到仓库：
   ```bash
   mv ~/Videos/Screencast*.webm ~/lab2/docs/play_real.webm
   ```

## 3. 交给维护者重新打包

```bash
# 在 Windows 上执行（仓库目录）
python tools/build_report.py && python tools/export_pdf.py && python tools/pack.py
```

打包脚本会优先使用 `docs/play_real.mp4`（若存在）作为提交视频，
并把真实截图一并打进 `submission/..._src/evidence/screens/real/`。

> webm → mp4 的转换可以在 Windows 端用 `ffmpeg`（`imageio-ffmpeg` 自带）完成，
> 也可以直接提交 webm 让维护者转换。
