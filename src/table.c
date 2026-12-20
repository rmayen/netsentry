#include "table.h"

#include <stdalign.h>
#include <stdlib.h>
#include <string.h>

#define NONE UINT32_MAX

/*
 * Entries refer to each other by array index. Each one is in two lists: the
 * chain of its hash bucket, and the usage list that runs from the most to the
 * least recently used entry.
 */
struct entry {
    uint8_t key[TABLE_KEY_SIZE];
    uint32_t chain_next;
    uint32_t newer;
    uint32_t older;
};

struct table {
    uint32_t capacity;
    uint32_t count;
    uint32_t newest;
    uint32_t oldest;
    size_t value_size;
    uint64_t evictions;
    uint32_t *buckets; /* first entry of each chain; one bucket per entry */
    struct entry *entries;
    uint8_t *values; /* values[i * value_size] belongs to entries[i] */
};

struct table *table_create(size_t capacity, size_t value_size)
{
    if (capacity == 0 || capacity >= NONE || value_size == 0)
        return NULL;

    struct table *table = calloc(1, sizeof(*table));
    if (table == NULL)
        return NULL;

    /* Round up so that every value in the array is correctly aligned. */
    size_t align = alignof(max_align_t);
    value_size = (value_size + align - 1) / align * align;

    table->capacity = (uint32_t)capacity;
    table->value_size = value_size;
    table->newest = NONE;
    table->oldest = NONE;
    table->buckets = calloc(capacity, sizeof(*table->buckets));
    table->entries = calloc(capacity, sizeof(*table->entries));
    table->values = calloc(capacity, value_size);
    if (table->buckets == NULL || table->entries == NULL ||
        table->values == NULL) {
        table_destroy(table);
        return NULL;
    }
    for (size_t i = 0; i < capacity; i++)
        table->buckets[i] = NONE;
    return table;
}

void table_destroy(struct table *table)
{
    if (table == NULL)
        return;
    free(table->buckets);
    free(table->entries);
    free(table->values);
    free(table);
}

/* FNV-1a. */
static uint32_t *bucket_for(struct table *table, const uint8_t *key)
{
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < TABLE_KEY_SIZE; i++)
        hash = (hash ^ key[i]) * 16777619u;
    return &table->buckets[hash % table->capacity];
}

static void *value_at(struct table *table, uint32_t index)
{
    return table->values + (size_t)index * table->value_size;
}

static void usage_remove(struct table *table, uint32_t index)
{
    struct entry *entry = &table->entries[index];
    if (entry->newer != NONE)
        table->entries[entry->newer].older = entry->older;
    else
        table->newest = entry->older;
    if (entry->older != NONE)
        table->entries[entry->older].newer = entry->newer;
    else
        table->oldest = entry->newer;
}

static void usage_add_newest(struct table *table, uint32_t index)
{
    struct entry *entry = &table->entries[index];
    entry->newer = NONE;
    entry->older = table->newest;
    if (table->newest != NONE)
        table->entries[table->newest].newer = index;
    else
        table->oldest = index;
    table->newest = index;
}

/* Frees the least recently used entry and returns its index for reuse. */
static uint32_t evict_oldest(struct table *table)
{
    uint32_t index = table->oldest;
    uint32_t *link = bucket_for(table, table->entries[index].key);
    while (*link != index)
        link = &table->entries[*link].chain_next;
    *link = table->entries[index].chain_next;

    usage_remove(table, index);
    table->evictions++;
    return index;
}

void *table_find(struct table *table, const uint8_t key[TABLE_KEY_SIZE])
{
    uint32_t index = *bucket_for(table, key);
    while (index != NONE) {
        if (memcmp(table->entries[index].key, key, TABLE_KEY_SIZE) == 0) {
            usage_remove(table, index);
            usage_add_newest(table, index);
            return value_at(table, index);
        }
        index = table->entries[index].chain_next;
    }
    return NULL;
}

void *table_find_or_add(struct table *table, const uint8_t key[TABLE_KEY_SIZE])
{
    void *existing = table_find(table, key);
    if (existing != NULL)
        return existing;

    uint32_t index = table->count < table->capacity ? table->count++
                                                    : evict_oldest(table);
    struct entry *entry = &table->entries[index];
    memcpy(entry->key, key, TABLE_KEY_SIZE);
    uint32_t *bucket = bucket_for(table, key);
    entry->chain_next = *bucket;
    *bucket = index;
    usage_add_newest(table, index);

    void *value = value_at(table, index);
    memset(value, 0, table->value_size);
    return value;
}

size_t table_count(const struct table *table)
{
    return table->count;
}

uint64_t table_evictions(const struct table *table)
{
    return table->evictions;
}

size_t table_longest_chain(const struct table *table)
{
    size_t longest = 0;
    for (uint32_t i = 0; i < table->capacity; i++) {
        size_t length = 0;
        for (uint32_t at = table->buckets[i]; at != NONE;
             at = table->entries[at].chain_next)
            length++;
        if (length > longest)
            longest = length;
    }
    return longest;
}
