# Native reproduction environment for Lab 2A.
#
#   docker build -t lab2a -f env/Dockerfile .
#   docker run --rm -it -v "%cd%":/work lab2a            (Windows)
#   docker run --rm -it -v "$PWD":/work lab2a            (Linux/macOS)
#
# The image is 32-bit Ubuntu 16.04, i.e. the glibc (2.23) the ctf-wiki binaries
# were compiled against -- exactly what the report's analysis assumes.
FROM i386/ubuntu:16.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip gcc-multilib gdb file vim less \
        netcat-openbsd ipython3 git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir pwntools==4.11.0 pyelftools capstone

# checksec (shell script from pwntools' dependency set is not packaged on 16.04)
RUN curl -fsSL https://raw.githubusercontent.com/slimm609/checksec.sh/master/checksec \
        -o /usr/local/bin/checksec && chmod +x /usr/local/bin/checksec || true

WORKDIR /work
CMD ["/bin/bash"]
