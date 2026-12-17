/* Host platform layer: the harness built natively produces the reference results. */
#include <stdio.h>
#include <stdlib.h>

void plat_puts(const char *s) { fputs(s, stdout); }
void plat_exit(void)
{
    fflush(stdout);
    exit(0);
}
