/* bench_common.h - shared timing statistics for the lattice benchmark harnesses.
 *
 * Timing method: clock_gettime(CLOCK_MONOTONIC_RAW) around each single
 * operation, in nanoseconds. All iteration counts are fixed at compile
 * time in each harness. Statistics: min, mean, median, p95, max.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef BENCH_COMMON_H
#define BENCH_COMMON_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static inline uint64_t
bench_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int
cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* Print one statistics row. `samples` is sorted in place.
 * Units: microseconds, 3 decimals. p95 index: ceil(0.95*n)-1. */
static void
bench_print_row(const char *op, uint64_t *samples, size_t n)
{
    double mean = 0.0, median, p95;
    uint64_t min, max;
    size_t i;

    qsort(samples, n, sizeof(uint64_t), cmp_u64);
    min = samples[0];
    max = samples[n - 1];
    for (i = 0; i < n; i++)
        mean += (double)samples[i];
    mean /= (double)n;
    median = (n % 2) ? (double)samples[n / 2]
                     : ((double)samples[n / 2 - 1] + (double)samples[n / 2]) / 2.0;
    {
        size_t idx = (size_t)((95 * n + 99) / 100) - 1; /* ceil(0.95*n)-1 */
        if (idx >= n)
            idx = n - 1;
        p95 = (double)samples[idx];
    }
    printf("%-28s %6zu %12.3f %12.3f %12.3f %12.3f %12.3f\n",
           op, n, min / 1000.0, mean / 1000.0, median / 1000.0, p95 / 1000.0,
           max / 1000.0);
}

static void
bench_print_table_header(void)
{
    printf("%-28s %6s %12s %12s %12s %12s %12s\n", "operation", "n",
           "min_us", "mean_us", "median_us", "p95_us", "max_us");
}

#endif /* BENCH_COMMON_H */
