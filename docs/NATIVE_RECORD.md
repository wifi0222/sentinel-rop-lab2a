# 原生录屏指南（3 种方式，任选其一）

> 目的：拿到“真实 Linux 内核 + 真实 fork/exec”的运行记录，替换/补充当前的
> Qiling 仿真证据。记录文件交给 `tools/cast_to_video.py` 即可生成正式视频。

## 方式 A：在你的 Ubuntu VM 里录制（推荐）

前提：VM 能联网、能 `sudo apt`。

```bash
# 0) 进入仓库（VM 里已有仓库则跳过）
git clone <你的仓库地址> lab2 && cd lab2

# 1) 安装录制与运行依赖
sudo apt update
sudo apt install -y asciinema python3-pip patchelf
python3 -m pip install pwntools pyelftools capstone

# 2) 一键录制（脚本会自动用仓库自带 ld-2.23 跑 8 个 32 位用例 + libc 实验）
REC=asciinema bash tools/native_capture.sh
```

产物：`evidence/native/session-*.cast`。把它发给维护者，或在本机执行：

```bash
python3 -m pip install imageio-ffmpeg pillow
python tools/cast_to_video.py evidence/native/session-*.cast -o docs/play_native.mp4
```

## 方式 B：Docker（任意装了 Docker 的主机）

```bash
docker compose -f env/docker-compose.yml run --rm lab2a \
    bash -lc 'script -q -e -c "python3 src/run_all.py" /work/evidence/native/session.log'
python tools/cast_to_video.py evidence/native/session.log --plain -o docs/play_native.mp4
```

## 方式 C：手写 key 的 SSH 远程执行（维护者代跑）

在 VM 里：

```bash
sudo apt install -y openssh-server
sudo systemctl enable --now ssh
hostname -I
mkdir -p ~/.ssh && chmod 700 ~/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOL3+lFcWUaodcBLlvuF6b+hwZTYYRVgjYK9Dz3Wsp82 lab2a-dsh' >> ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

把 `IP + 用户名` 告知维护者后，维护者执行：

```bash
ssh -i <私钥> user@IP 'cd lab2 && REC=asciinema bash tools/native_capture.sh'
scp -i <私钥> user@IP:lab2/evidence/native/session-*.cast .
python tools/cast_to_video.py session-*.cast -o docs/play_native.mp4
```

## 注意

- VM 是 Ubuntu 22.04 时 glibc 为 2.35，`native_capture.sh` 已设置
  `LAB2_LOADER=bin/ld-linux.so.2`，让目标用仓库自带的 2.23 运行，偏移与分析环境一致。
- 64 位 ret2csu 与 SROP 的偏移依赖各自架构的 libc/内核语义，原生录屏可只覆盖
  8 个 32 位用例 + libc 实验；ret2csu/SROP 的验证记录已有（Qiling）。
- 录制完成后建议把 `docs/play_native.mp4` 重命名为 `play.mp4` 再打包。
