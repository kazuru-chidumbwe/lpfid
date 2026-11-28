// S48 dynamic check helper: drives padata_free_shell and padata_replace once, then refuses to stay loaded.
#include <linux/module.h>
#include <linux/padata.h>
#include <linux/cpumask.h>

static int __init padtest_init(void)
{
	struct padata_instance *pinst;
	struct padata_shell *ps;

	pinst = padata_alloc("s48padtest");
	if (!pinst)
		return -ENOMEM;
	ps = padata_alloc_shell(pinst);
	if (ps)
		padata_free_shell(ps);			/* -> padata_free_shell.part.0 */
	padata_set_cpumask(pinst, PADATA_CPU_SERIAL,
			   (struct cpumask *)cpu_online_mask);	/* -> padata_replace */
	padata_free(pinst);
	pr_info("s48padtest: done\n");
	return -EAGAIN;
}
module_init(padtest_init);
MODULE_LICENSE("GPL");
