# build target, used for building the binary, providing shared libraries and could be used as a development env
FROM ubuntu:22.04 as build

ENV MOS_PASSWD=testpassword

# install build dependencies
RUN sed -i 's@//.*archive.ubuntu.com@//mirrors.aliyun.com@g' /etc/apt/sources.list && \
    set -x;buildDeps='g++ make cmake libssl-dev file docbook2x mosquitto' && \
    apt-get update && \
    apt-get -y install $buildDeps

# create flashmq user and group for runtime image below
RUN useradd --system --shell /bin/false --user-group --no-log-init flashmq

WORKDIR /usr/src/app
COPY . .
RUN ./build.sh

RUN mkdir /usr/FuzzingDict && \
    cp /usr/src/app/FlashMQBuildRelease/flashmq /usr/FuzzingDict/flashmq && \
#     /usr/FuzzingDict/flashmq && \
    sh -c '/bin/echo -e "$MOS_PASSWD\n$MOS_PASSWD" | mosquitto_passwd -c /etc/mosquitto/pwfile.example test1' && \
    cp /etc/mosquitto/pwfile.example /usr/FuzzingDict/pwfile.example

COPY flashmq.conf /usr/FuzzingDict/flashmq.conf

EXPOSE 1883
WORKDIR /usr/FuzzingDict
CMD ["/usr/FuzzingDict/flashmq -c ./flashmq.conf"]