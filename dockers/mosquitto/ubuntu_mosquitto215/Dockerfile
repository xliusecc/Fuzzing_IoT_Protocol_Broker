FROM ubuntu:22.04

#RUN addgroup -S mosquitto && \
#    adduser -S -H -h /var/empty -s /sbin/nologin -D -G mosquitto mosquitto
RUN groupadd -r mosquitto && \
    useradd --system --home-dir /var/empty --shell /sbin/nologin --no-create-home --gid mosquitto --groups mosquitto mosquitto

ENV PATH=/usr/local/bin:/usr/local/sbin:$PATH
ENV MOSQUITTO_VERSION=2.0.15
ENV MOS_PASSWD=testpassword

RUN sed -i 's@//.*archive.ubuntu.com@//mirrors.aliyun.com@g' /etc/apt/sources.list && \
    set -x;buildDeps='git cmake openssl curl ca-certificates wget libssl-dev libcjson-dev libc-ares-dev libc-ares2 build-essential libwrap0-dev python3-distutils uuid-dev libwebsockets-dev python3.10 python3-pip' && \
    apt-get update && \
    apt-get install -y $buildDeps && \
    mkdir -p /var/lib/mosquitto && \
    touch /var/lib/mosquitto/.keep && \
    mkdir -p /etc/mosquitto.d && \
    mkdir -p /etc/mosquitto/conf.d && \
    wget http://mosquitto.org/files/source/mosquitto-${MOSQUITTO_VERSION}.tar.gz && \
    tar xzfv mosquitto-${MOSQUITTO_VERSION}.tar.gz && \
    mv mosquitto-${MOSQUITTO_VERSION} mosquitto && \
    rm mosquitto-${MOSQUITTO_VERSION}.tar.gz && \
    cd mosquitto && \
    make && make install && \
    ldconfig && \
   # make -j "$(nproc)" \
   #   CFLAGS="-Wall -O2 -I/libwebsockets/include" \
   #   LDFLAGS="-L/libwebsockets/lib" \
   #   WITH_SRV=yes \
   #   WITH_STRIP=yes \
   #   WITH_ADNS=no \
   #   WITH_DOCS=no \
   #   WITH_MEMORY_TRACKING=no \
   #   WITH_TLS_PSK=no \
   #   WITH_WEBSOCKETS=yes \
   # binary && \
   # install -s -m755 client/mosquitto_pub /usr/bin/mosquitto_pub && \
   # install -s -m755 client/mosquitto_rr /usr/bin/mosquitto_rr && \
   # install -s -m755 client/mosquitto_sub /usr/bin/mosquitto_sub && \
   # install -s -m644 lib/libmosquitto.so.1 /usr/lib/libmosquitto.so.1 && \
   # ln -sf /usr/lib/libmosquitto.so.1 /usr/lib/libmosquitto.so && \
   # install -s -m755 src/mosquitto /usr/sbin/mosquitto && \
   # install -s -m755 src/mosquitto_passwd /usr/bin/mosquitto_passwd && \
    cd / && rm -rf mosquitto && \
#    pip install scapy && \
    mkdir /usr/MPSpotter
    
COPY mos.conf /etc/mosquitto/conf.d/mos.conf
COPY run.sh /usr/MPSpotter/run.sh
ADD MPSpotter.tar.gz /usr/

RUN cd /usr/MPSpotter/ && \
    pip3 install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple && \
    pip3 install func_timeout -i https://pypi.tuna.tsinghua.edu.cn/simple && \
#    echo 6 | apt-get install -y expect && \
#    expect -c "\
#    spawn mosquitto_passwd -c /etc/mosquitto/pwfile.example test1 \
#    expect \"Password:\" ;\
#    send \"testpassword\r\" ;\
#    expect \"Reenter password:\" ;\
#    send \"testpassword\r\" ;\
#    expect eof\
#    "
    sh -c '/bin/echo -e "$MOS_PASSWD\n$MOS_PASSWD" | mosquitto_passwd -c /etc/mosquitto/pwfile.example test1'

EXPOSE 1883
WORKDIR /usr/MPSpotter
CMD ["/bin/bash"]
