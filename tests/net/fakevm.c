// fakevm: stands in for a guest on hosts without KVM, for catnap's network tests.
//
//   fakevm TAP MAC IP/PREFIX GATEWAY DNS MTU COMMAND
//
// Attaches to the host TAP device napd created (the VM's NIC), then moves into
// a new network and mount namespace with its own "eth0" TAP device configured
// like the real agent would, relays Ethernet frames between the two, and runs
// COMMAND with /bin/sh there. Exits with COMMAND's status.
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int open_tap(const char *name) {
  int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
  if (fd < 0) { perror("open /dev/net/tun"); exit(125); }
  struct ifreq ifr = {0};
  ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
  strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
  if (ioctl(fd, TUNSETIFF, &ifr) < 0) { perror(name); exit(125); }
  return fd;
}

static void run(const char *cmd) {
  if (system(cmd) != 0) { fprintf(stderr, "fakevm: %s failed\n", cmd); exit(125); }
}

int main(int argc, char **argv) {
  if (argc != 8) { fprintf(stderr, "usage: fakevm TAP MAC IP/PREFIX GW DNS MTU COMMAND\n"); return 125; }
  const char *tap = argv[1], *mac = argv[2], *cidr = argv[3], *gw = argv[4], *dns = argv[5], *mtu = argv[6];
  int host = open_tap(tap);
  if (unshare(CLONE_NEWNET | CLONE_NEWNS) < 0) { perror("unshare"); return 125; }
  if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) { perror("mount private"); return 125; }
  int guest = open_tap("eth0");
  char cmd[512];
  snprintf(cmd, sizeof cmd,
           "ip link set lo up && ip link set eth0 address %s mtu %s up && ip addr add %s dev eth0 && "
           "ip route add default via %s", mac, mtu, cidr, gw);
  run(cmd);
  char resolv[] = "/tmp/fakevm-resolv-XXXXXX";
  int rfd = mkstemp(resolv);
  dprintf(rfd, "nameserver %s\nsearch catnap\n", dns);
  close(rfd);
  if (mount(resolv, "/etc/resolv.conf", NULL, MS_BIND, NULL) < 0) { perror("bind resolv.conf"); return 125; }
  pid_t relay = fork();
  if (relay == 0) {
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    struct pollfd fds[2] = {{host, POLLIN, 0}, {guest, POLLIN, 0}};
    char buf[65536];
    for (;;) {
      if (poll(fds, 2, -1) < 0) continue;
      for (int i = 0; i < 2; i++) {
        if (!(fds[i].revents & POLLIN)) continue;
        ssize_t n = read(fds[i].fd, buf, sizeof buf);
        if (n > 0) (void)!write(fds[1 - i].fd, buf, (size_t)n);
      }
    }
  }
  int status = system(argv[7]);
  kill(relay, SIGKILL);
  waitpid(relay, NULL, 0);
  umount("/etc/resolv.conf");
  unlink(resolv);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 125;
}
