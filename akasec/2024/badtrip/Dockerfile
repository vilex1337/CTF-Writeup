FROM archlinux


RUN pacman -Sy
RUN pacman -S --noconfirm socat

WORKDIR /chal
COPY bad_trip /chal
COPY flag.txt /chal
