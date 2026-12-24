MODULE_NAME = net
C_CODE = main.c devices.c protocols.c proto/arp.c proto/ip.c proto/parts.c proto/icmp.c proto/udp.c proto/ports.c proto/tcp.c proto/sockets.c proto/dhcp.c proto/linklocal.c
ASM_CODE =
CLEAN =
ALL_TARGETS =

LDOPTS = $(STAGING)/lib/libauth.a $(STAGING)/lib/libdevmgr.a
ALL_OBJS = $(STAGING)/lib/libauth.a $(STAGING)/lib/libdevmgr.a

include $(BUILD_HELPERS)/Makefile.user
