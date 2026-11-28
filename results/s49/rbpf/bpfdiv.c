// S49 R-bpf helper: run "r0 = S32_MIN; r0 s/= 2 (ALU32 DIV K, off 1); exit" in the BPF interpreter and print r0.
// Unfixed ___bpf_prog_run gives 0x40000000 (abs() of S32_MIN sign-extends into the 64-bit dividend); fixed 0xc0000000.
#include <linux/module.h>
#include <linux/filter.h>

static char *phase = "?";
module_param(phase, charp, 0);

static int __init bpfdiv_init(void)
{
	struct bpf_insn insns[] = {
		BPF_MOV32_IMM(BPF_REG_0, (s32)0x80000000),
		{ .code = BPF_ALU | BPF_DIV | BPF_K, .dst_reg = BPF_REG_0, .src_reg = 0, .off = 1, .imm = 2 },
		BPF_EXIT_INSN(),
	};
	struct bpf_prog *fp;
	int err = 0, i;
	u32 r[3];

	fp = bpf_prog_alloc(bpf_prog_size(ARRAY_SIZE(insns)), 0);
	if (!fp)
		return -ENOMEM;
	memcpy(fp->insnsi, insns, sizeof(insns));
	fp->len = ARRAY_SIZE(insns);
	fp = bpf_prog_select_runtime(fp, &err);
	if (err) {
		pr_info("S49BPF %s select_runtime err=%d\n", phase, err);
		return -EINVAL;
	}
	for (i = 0; i < 3; i++)
		r[i] = bpf_prog_run(fp, NULL);
	pr_info("S49BPF %s sdiv32(S32_MIN,2)=0x%08x,0x%08x,0x%08x jited=%d func=%ps\n",
		phase, r[0], r[1], r[2], fp->jited, fp->bpf_func);
	bpf_prog_free(fp);
	return -EAGAIN;	/* nothing stays loaded; the helper can be inserted again */
}
module_init(bpfdiv_init);
MODULE_LICENSE("GPL");
