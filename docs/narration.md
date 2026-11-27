# 《实验 2A》真实录屏旁白（2 分 14 秒）

> 视频：`docs/play_real.mp4`（Ubuntu 22.04 VM 真实录屏，134 秒）
> 语速建议：每秒 4–5 个汉字；标点处自然停顿；“0x70”读作“零 x 七十”或“偏移七十”。

## 一、带时间码版

**0:00 – 0:20　开场**
这是《软件与系统安全》实验 2A 的演示。目标是在 Ubuntu 22.04 虚拟机上，用仓库自带的 glibc 2.23 运行库，完成十道栈溢出与 ROP 题。每题我们都会拿到一个真实的 shell，用 id 验证身份。

**0:20 – 0:33　ret2text**
第一题 ret2text。main 里的 gets 溢出，返回地址偏移 0x70；把它覆盖成 secure 函数里调用 system 的那条指令，程序就会执行 /bin/sh。

**0:33 – 0:47　ret2shellcode**
第二题 ret2shellcode。这题栈可执行，payload 先被 strncpy 复制到 buf2，再跳过去执行二十五字节的 shellcode。注意要用 loader 加 personality 启动，否则 .bss 不可执行。

**0:47 – 1:00　ret2syscall**
第三题 ret2syscall。静态链接、没有 system。我们用 pop eax 和 pop edx、ecx、ebx 两个 gadget，把寄存器设成 execve 的参数，最后 int 0x80。

**1:00 – 1:12　ret2libc1**
第四题 ret2libc1。二进制导入了 system，只读段里也有 /bin/sh，直接把返回地址改成 system 的 plt 表项，后面跟上参数字符串。

**1:12 – 1:25　ret2libc2**
第五题 ret2libc2。这题删掉了 /bin/sh。先用 gets 把字符串写进 .bss 的 buf2，再调用 system，参数就是 buf2。关键是按“被调用者视角”排布栈。

**1:25 – 1:38　ret2libc3**
第六题 ret2libc3。system 和 /bin/sh 都没有。第一轮用 puts 泄露 __libc_start_main 的地址，算出 libc 基址；第二轮再调用 system。第二轮偏移是 0x68。

**1:38 – 1:45　ret2dlresolve**
第七题 ret2dlresolve。完全没有 system 的导入。我们伪造 Elf32_Rel 和 Elf32_Sym，让动态链接器自己去解析 system。

**1:45 – 1:54　ret2dlresolve 手工版**
第八题是它的手工版。不用 pwntools 的辅助，自己算字节偏移和符号下标，还处理了 versym 这个隐藏的坑。

**1:54 – 2:04　SROP**
第九题 SROP。把 eax 设成 0x77 触发 sigreturn，内核按我们伪造的 sigcontext 恢复寄存器，再执行一次 execve。

**2:04 – 2:14　ret2csu + 收尾**
最后一题是 64 位的 ret2csu。用 __libc_csu_init 的两个通用 gadget 泄露 puts，再用 pop rdi 调用 system。十道题全部通过，报告和源码都已开源在 GitHub。

## 二、连续版（可直接喂给 TTS）

这是《软件与系统安全》实验 2A 的演示。目标是在 Ubuntu 22.04 虚拟机上，用仓库自带的 glibc 2.23 运行库，完成十道栈溢出与 ROP 题。每题我们都会拿到一个真实的 shell，用 id 验证身份。

第一题 ret2text。main 里的 gets 溢出，返回地址偏移 0x70；把它覆盖成 secure 函数里调用 system 的那条指令，程序就会执行 /bin/sh。

第二题 ret2shellcode。这题栈可执行，payload 先被 strncpy 复制到 buf2，再跳过去执行二十五字节的 shellcode。注意要用 loader 加 personality 启动，否则 .bss 不可执行。

第三题 ret2syscall。静态链接、没有 system。我们用 pop eax 和 pop edx、ecx、ebx 两个 gadget，把寄存器设成 execve 的参数，最后 int 0x80。

第四题 ret2libc1。二进制导入了 system，只读段里也有 /bin/sh，直接把返回地址改成 system 的 plt 表项，后面跟上参数字符串。

第五题 ret2libc2。这题删掉了 /bin/sh。先用 gets 把字符串写进 .bss 的 buf2，再调用 system，参数就是 buf2。关键是按“被调用者视角”排布栈。

第六题 ret2libc3。system 和 /bin/sh 都没有。第一轮用 puts 泄露 __libc_start_main 的地址，算出 libc 基址；第二轮再调用 system。第二轮偏移是 0x68。

第七题 ret2dlresolve。完全没有 system 的导入。我们伪造 Elf32_Rel 和 Elf32_Sym，让动态链接器自己去解析 system。

第八题是它的手工版。不用 pwntools 的辅助，自己算字节偏移和符号下标，还处理了 versym 这个隐藏的坑。

第九题 SROP。把 eax 设成 0x77 触发 sigreturn，内核按我们伪造的 sigcontext 恢复寄存器，再执行一次 execve。

最后一题是 64 位的 ret2csu。用 __libc_csu_init 的两个通用 gadget 泄露 puts，再用 pop rdi 调用 system。十道题全部通过，报告和源码都已开源在 GitHub。

## 三、录制与合并

```bash
# 1) 用手机/Audacity 录一条音轨，保存为 narration.wav
# 2) 在仓库目录合并（保持原画面，不重新编码）
ffmpeg -i docs/play_real.mp4 -i narration.wav \
       -c:v copy -c:a aac -b:a 128k -shortest docs/play_voiced.mp4
# 3) 重新打包
python tools/pack.py
```

> 注意：打包脚本默认取 `docs/play_real.mp4`；如果希望提交带旁白的版本，
> 把 `play_voiced.mp4` 覆盖成 `play_real.mp4` 再打包即可。
