#include "table.h"

#include <stdalign.h>
#include <string.h>

#include "check.h"

static void make_key(uint8_t key[TABLE_KEY_SIZE], uint32_t number)
{
    memset(key, 0, TABLE_KEY_SIZE);
    memcpy(key, &number, sizeof(number));
}

static uint32_t *find(struct table *table, uint32_t number)
{
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, number);
    return table_find(table, key);
}

static uint32_t *find_or_add(struct table *table, uint32_t number)
{
    uint8_t key[TABLE_KEY_SIZE];
    make_key(key, number);
    return table_find_or_add(table, key);
}

static void test_add_and_find(void)
{
    struct table *t = table_create(8, sizeof(uint32_t));
    CHECK(t != NULL);
    CHECK(find(t, 1) == NULL);
    CHECK(*find_or_add(t, 1) == 0);
    *find_or_add(t, 1) = 11;
    *find_or_add(t, 2) = 22;
    CHECK(*find(t, 1) == 11 && *find(t, 2) == 22);
    CHECK(table_count(t) == 2 && table_evictions(t) == 0);
    table_destroy(t);
}

static void test_full_table_evicts_least_recently_used(void)
{
    struct table *t = table_create(3, sizeof(uint32_t));
    *find_or_add(t, 1) = 11;
    *find_or_add(t, 2) = 22;
    *find_or_add(t, 3) = 33;
    CHECK(find(t, 1) != NULL); /* now 2 is the oldest */

    /* The new entry reuses the slot of 2 but must not see its value. */
    CHECK(*find_or_add(t, 4) == 0);
    CHECK(find(t, 2) == NULL);
    CHECK(*find(t, 1) == 11 && *find(t, 3) == 33);
    CHECK(table_count(t) == 3 && table_evictions(t) == 1);
    table_destroy(t);
}

static void test_single_entry(void)
{
    struct table *t = table_create(1, sizeof(uint32_t));
    for (uint32_t i = 0; i < 10; i++)
        *find_or_add(t, i) = i;
    CHECK(*find(t, 9) == 9 && find(t, 8) == NULL);
    CHECK(table_count(t) == 1 && table_evictions(t) == 9);
    table_destroy(t);
}

/* Many evictions, so that every chain is changed many times. After each step
 * the last 100 keys, and only those, must be present. */
static void test_many_keys(void)
{
    struct table *t = table_create(100, sizeof(uint32_t));
    for (uint32_t i = 0; i < 20000; i++)
        *find_or_add(t, i) = i;
    CHECK(table_count(t) == 100 && table_evictions(t) == 19900);
    for (uint32_t i = 0; i < 19900; i++)
        CHECK(find(t, i) == NULL);
    for (uint32_t i = 19900; i < 20000; i++)
        CHECK(find(t, i) != NULL && *find(t, i) == i);
    table_destroy(t);
}

static void test_values_are_aligned(void)
{
    struct table *t = table_create(4, 1);
    for (uint32_t i = 0; i < 4; i++)
        CHECK((uintptr_t)find_or_add(t, i) % alignof(max_align_t) == 0);
    table_destroy(t);
}

static void test_hash_spreads_keys(void)
{
    /* With as many buckets as keys, chains stay short. The exact length
     * depends on the hash, so the limit is generous. */
    struct table *t = table_create(1000, sizeof(uint32_t));
    for (uint32_t i = 0; i < 1000; i++)
        find_or_add(t, i);
    CHECK(table_longest_chain(t) >= 1);
    CHECK(table_longest_chain(t) <= 20);
    table_destroy(t);
}

static void test_bad_sizes(void)
{
    CHECK(table_create(0, 4) == NULL);
    CHECK(table_create(4, 0) == NULL);
    table_destroy(NULL);
}

int main(void)
{
    test_add_and_find();
    test_full_table_evicts_least_recently_used();
    test_single_entry();
    test_many_keys();
    test_values_are_aligned();
    test_hash_spreads_keys();
    test_bad_sizes();
    return check_result();
}
