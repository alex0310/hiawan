/* Unit-тесты C-заголовка hiawan_mark.h (§19, §17 ТЗ).
 * Компилируется tools/check-c-header.sh с -Wall -Wextra -Werror. */
#include "hiawan_mark.h"

#include <assert.h>
#include <stdio.h>

int main(void)
{
    /* Младшие 16 бит mwan3/qosify сохраняются. */
    assert(hiawan_apply_mark(0x0000ABCDu, 1, 0x2A, true, false) == 0x6A01ABCDu);
    assert(hiawan_apply_mark(0x00001234u, 0, 0, false, false) == 0x00001234u);

    /* Старые биты Hiawan полностью пересобираются. */
    assert(hiawan_apply_mark(0xFFFFBEEFu, 0, 0, false, false) == 0x0000BEEFu);

    /* tag = 0xFF не затирает Bypass/Drop. */
    assert(hiawan_apply_mark(0u, 0, 0xFFu, false, false) == 0x3F000000u);

    /* Routing ID и флаги. */
    assert(hiawan_apply_mark(0u, 255u, 0, false, false) == 0x00FF0000u);
    assert(hiawan_apply_mark(0u, 0, 0, true, true) == 0xC0000000u);

    /* Константы согласованы с битовой картой. */
    assert((HIAWAN_ROUTE_MASK | HIAWAN_TAG_MASK | HIAWAN_BYPASS_BIT | HIAWAN_DROP_BIT)
           == HIAWAN_MARK_MASK);
    assert((HIAWAN_MARK_MASK & HIAWAN_OPENWRT_MASK) == 0u);
    assert(HIAWAN_FWMARK_KEEP_MASK == ~HIAWAN_ROUTE_MASK);
    assert(sizeof(struct hiawan_pubkey) == 42u);

    puts("OK: hiawan_mark.h: константы и hiawan_apply_mark проверены");
    return 0;
}
