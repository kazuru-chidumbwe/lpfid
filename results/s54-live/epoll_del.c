/* S54 running-kernel trigger: EPOLL_CTL_ADD then EPOLL_CTL_DEL on a pipe, so the kernel runs do_epoll_ctl ->
 * ep_remove_safe -> __ep_remove (the function SUSE's livepatch for CVE-2026-46242 replaces). */
#include <stdio.h>
#include <sys/epoll.h>
#include <unistd.h>
int main(void)
{
	int p[2], ep = epoll_create1(0);
	struct epoll_event ev = { .events = EPOLLIN };
	if (ep < 0 || pipe(p)) { perror("setup"); return 1; }
	for (int i = 0; i < 3; i++) {
		if (epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) || epoll_ctl(ep, EPOLL_CTL_DEL, p[0], NULL)) {
			perror("epoll_ctl"); return 1;
		}
	}
	printf("S54LIVE epoll_del ok\n");
	return 0;
}
