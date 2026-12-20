#ifndef NETSENTRY_TABLE_H
#define NETSENTRY_TABLE_H

#include <stddef.h>
#include <stdint.h>

/* Big enough for an IP address (17 bytes) and a port (2 bytes). */
#define TABLE_KEY_SIZE 19

/*
 * A hash table with a fixed number of entries. All memory is allocated by
 * table_create. When the table is full, adding a key evicts the least recently
 * used entry.
 */
struct table;

struct table *table_create(size_t capacity, size_t value_size);
void table_destroy(struct table *table);

/* Returns the value for key and marks it as recently used, or NULL. */
void *table_find(struct table *table, const uint8_t key[TABLE_KEY_SIZE]);

/* Returns the existing value, or a new one filled with zeros. Never fails.
 * The pointer is valid until the next call that adds a key. */
void *table_find_or_add(struct table *table,
                        const uint8_t key[TABLE_KEY_SIZE]);

size_t table_count(const struct table *table);
uint64_t table_evictions(const struct table *table);

/* The length of the longest hash chain. For tests, which use it to check that
 * the hash spreads the keys. */
size_t table_longest_chain(const struct table *table);

#endif
