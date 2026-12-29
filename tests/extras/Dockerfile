# What files say besides, and the rights that a program gives: they have to be there in each step, in the
# image, and in what is copied from another one.
FROM alpine:3 AS one
RUN apk add -q libcap attr
COPY look.sh /look.sh
RUN mkdir /given && cp /bin/busybox /given/busybox && setcap cap_net_raw,cap_chown=ep /given/busybox && setfattr -n user.mine -v hello /given/busybox
RUN getcap /given/busybox && [ "$(getfattr --only-values -n user.mine /given/busybox 2>/dev/null)" = hello ]
FROM one
COPY --from=one /given/busybox /copied/busybox
CMD ["sh", "/look.sh"]
