FROM debian:12

ENV GID=1234
ENV UID=1234

RUN DEBIAN_FRONTEND=noninteractive RUNLEVEL=1 apt-get update
RUN DEBIAN_FRONTEND=noninteractive RUNLEVEL=1 apt-get update && apt-get -y install build-essential libssl-dev libldap2-dev autoconf2.69 automake1.11 flex byacc gawk git vim procps net-tools libtre5 libtre-dev msmtp libcurl4-openssl-dev libjansson-dev

RUN mkdir -p /x3
RUN mkdir -p /x3/x3src
COPY . /x3/x3src

RUN groupadd -g ${GID} x3
RUN useradd -u ${UID} -g ${GID} x3
RUN chown -R x3:x3 /x3
USER x3

WORKDIR  /x3/x3src

# Optional: compiler flags to build X3 with instead of configure's defaults,
# e.g. --build-arg X3_CFLAGS="-g -O1 -fsanitize=address -fno-omit-frame-pointer"
# (the CI AddressSanitizer job does this).  Empty or unset: the usual build.
ARG X3_CFLAGS=""

#RUN ./autogen.sh
RUN if [ -n "$X3_CFLAGS" ]; then export CFLAGS="$X3_CFLAGS"; fi; \
    ./configure --prefix=/x3 --sysconfdir=/x3/data --localstatedir=/x3/data --with-ldap --with-keycloak --enable-modules=snoop,memoserv,helpserv

RUN make
RUN make install

USER root
#Clean up build
#RUN apt-get remove -y build-essential && apt-get autoremove -y
#RUN apt-get clean
RUN chown -R x3:x3 /x3/bin /x3/data

USER x3

#COPY docker/x3.conf-dist /x3/data/x3.conf-dist
COPY docker/dockerentrypoint.sh /dockerentrypoint.sh
# The mailer X3 runs (mail/mailer in x3.conf): hands mail to an SMTP server.
COPY docker/sendmail /usr/sbin/sendmail

ENTRYPOINT ["/dockerentrypoint.sh"]

# To debug, append "-d": it prints every raw line, passwords included.
CMD ["/x3/bin/x3", "-c", "/x3/data/x3.conf", "-f"]
