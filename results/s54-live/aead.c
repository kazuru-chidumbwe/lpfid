/* S54 running-kernel trigger: one AF_ALG AEAD encryption (gcm(aes)), so the kernel runs aead_recvmsg ->
 * _aead_recvmsg (the function SUSE's livepatch for CVE-2026-31431 replaces). */
#include <linux/if_alg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#ifndef SOL_ALG
#define SOL_ALG 279
#endif
int main(void)
{
	struct sockaddr_alg sa = { .salg_family = AF_ALG, .salg_type = "aead", .salg_name = "gcm(aes)" };
	unsigned char key[16] = { 0 }, buf[64] = { 0 }, out[64];
	char cbuf[CMSG_SPACE(4) + CMSG_SPACE(4 + 12) + CMSG_SPACE(4)] = { 0 };
	int tfm = socket(AF_ALG, SOCK_SEQPACKET, 0), op;
	if (tfm < 0 || bind(tfm, (struct sockaddr *)&sa, sizeof(sa))) { perror("bind gcm(aes)"); return 1; }
	if (setsockopt(tfm, SOL_ALG, ALG_SET_KEY, key, sizeof(key)) ||
	    setsockopt(tfm, SOL_ALG, ALG_SET_AEAD_AUTHSIZE, NULL, 16)) { perror("setsockopt"); return 1; }
	if ((op = accept(tfm, NULL, 0)) < 0) { perror("accept"); return 1; }
	struct iovec iov = { .iov_base = buf, .iov_len = 8 + 16 };          /* 8 bytes AAD + 16 bytes plaintext */
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof(cbuf) };
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
	c->cmsg_level = SOL_ALG; c->cmsg_type = ALG_SET_OP; c->cmsg_len = CMSG_LEN(4);
	*(unsigned int *)CMSG_DATA(c) = ALG_OP_ENCRYPT;
	c = CMSG_NXTHDR(&msg, c);
	c->cmsg_level = SOL_ALG; c->cmsg_type = ALG_SET_IV; c->cmsg_len = CMSG_LEN(4 + 12);
	struct af_alg_iv *iv = (struct af_alg_iv *)CMSG_DATA(c); iv->ivlen = 12; memset(iv->iv, 0, 12);
	c = CMSG_NXTHDR(&msg, c);
	c->cmsg_level = SOL_ALG; c->cmsg_type = ALG_SET_AEAD_ASSOCLEN; c->cmsg_len = CMSG_LEN(4);
	*(unsigned int *)CMSG_DATA(c) = 8;
	if (sendmsg(op, &msg, 0) < 0) { perror("sendmsg"); return 1; }
	ssize_t n = read(op, out, 8 + 16 + 16);
	if (n < 0) { perror("read"); return 1; }
	printf("S54LIVE aead ok, %zd bytes\n", n);
	return 0;
}
