# Lab 2A -- reproducible tasks
#
#   make rootfs     download the Ubuntu 16.04 i386 rootfs used by the emulator
#   make verify     run every exploit under Qiling and write transcripts
#   make analysis   regenerate the static analysis under evidence/analysis
#   make run-all    run every exploit against the local binaries (Linux only)
#   make report     build docs/report.docx
#   make slides     build the 5-minute defense deck (docs/slides.pptx)
#   make video      build the demo video from the verified transcripts
#   make package    build submission/<name>_<id>_EX2A.zip
#   make clean      remove caches and generated artefacts

PY ?= python
STUDENT ?= 王斐
STUDENT_ID ?= 2025XXXXXX

.PHONY: all rootfs rootfs64 verify verify64 analysis run-all report slides video package clean

all: verify report video package

rootfs:
	$(PY) env/make_rootfs.py

rootfs64:
	$(PY) env/make_rootfs.py --arch amd64

verify:
	$(PY) src/verify/verify_all.py

verify64:
	$(PY) src/verify/verify_ret2csu.py

analysis:
	$(PY) tools/dump_disasm.py > /dev/null
	$(PY) tools/analyze_all.py

run-all:
	$(PY) src/run_all.py

report:
	$(PY) tools/build_report.py --student "$(STUDENT)" --student-id "$(STUDENT_ID)"

slides:
	$(PY) tools/build_slides.py

video:
	$(PY) tools/build_video.py

package:
	$(PY) tools/pack.py --student "$(STUDENT)" --student-id "$(STUDENT_ID)"

clean:
	$(PY) -c "import shutil,pathlib;[shutil.rmtree(p,ignore_errors=True) for p in pathlib.Path('.').rglob('__pycache__')]"
	rm -f docs/report.docx docs/report.pdf submission/*.zip
	rm -rf evidence/frames
