# 提交前检查清单（Lab 2A）

按顺序执行，全部完成后再上传 ZIP。

## 1. 填个人信息

编辑仓库根目录的 `student.json`：

```json
{
  "name": "王斐",
  "student_id": "你的真实学号",
  "git_url": "https://gitee.com/你的账号/ucas-lab2a"
}
```

## 2. 重新生成报告（封面/附录会用到学号与仓库地址）

```bash
python tools/build_report.py     # 读取 student.json
python tools/export_pdf.py       # 需要 Windows + Word；Linux 可跳过，只交 docx
```

## 3. 推送到公开仓库

```bash
git add -A
git commit -m "docs: fill student id and repo url"
git remote add origin <你的仓库地址>
git push -u origin main
```

确认仓库为 Public（或提交后改为 Public），且提交记录完整。

## 4. 打包

```bash
python tools/pack.py
```

产物：`submission/王斐_<学号>_EX2A.zip`（普通 ZIP，未加密）。

## 5. 上传前自检

- [ ] ZIP 内目录为 `王斐_<学号>_EX2A/`，含 `_src/`、`_report.pdf`、`_play.mp4`
- [ ] 报告封面学号、Git 链接正确
- [ ] 视频能播放，能看到 10 个用例的验证输出
- [ ] 未使用 rar/7z，未加密
- [ ] 截止时间：2026-12-10 23:55（课程网站）

## 6. 可选：原生复现与补录视频

```bash
docker compose -f env/docker-compose.yml run --rm lab2a python3 src/run_all.py
```

若有 Linux 主机，建议用 `tools/record_demo.sh` + asciinema/OBS 重新录制一段
真实终端视频，替换 `docs/play.mp4` 后重新打包。
