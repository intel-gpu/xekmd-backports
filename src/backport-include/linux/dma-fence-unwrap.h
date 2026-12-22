/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __BACKPORT_LINUX_DMA_FENCE_UNWRAP_H
#define __BACKPORT_LINUX_DMA_FENCE_UNWRAP_H

#if HAVE_DMA_FENCE_UNWRAP_H
#include_next <linux/dma-fence-unwrap.h>
#else
#include <linux/dma-fence.h>
#include <linux/dma-fence-array.h>
#include <linux/dma-fence-chain.h>

struct dma_fence_unwrap {
	struct dma_fence *chain;
	struct dma_fence *array;
	unsigned int index;
};

struct dma_fence *dma_fence_array_first(struct dma_fence *head)
{
	struct dma_fence_array *array;

	if (!head)
		return NULL;

	array = to_dma_fence_array(head);
	if (!array)
		return head;

	if (!array->num_fences)
		return NULL;

	return array->fences[0];
}

static inline struct dma_fence *dma_fence_unwrap_array(struct dma_fence_unwrap *cursor)
{
	struct dma_fence_array *array;

	cursor->array = dma_fence_chain_contained(cursor->chain);
	cursor->index = 0;
	return dma_fence_array_first(cursor->array);
}

static inline struct dma_fence *dma_fence_unwrap_first(struct dma_fence *head, struct dma_fence_unwrap *cursor)
{
	cursor->chain = dma_fence_get(head);
	return dma_fence_unwrap_array(cursor);
}

static inline struct dma_fence *dma_fence_unwrap_next(struct dma_fence_unwrap *cursor)
{
	struct dma_fence_array *array = to_dma_fence_array(cursor->array);

	++cursor->index;
	if (array && cursor->index < array->num_fences)
		return array->fences[cursor->index];
	cursor->chain = dma_fence_chain_walk(cursor->chain);
	return dma_fence_unwrap_array(cursor);
}

#define dma_fence_unwrap_for_each(fence, cursor, head) \
	for (fence = dma_fence_unwrap_first(head, cursor); fence; \
	     fence = dma_fence_unwrap_next(cursor))
#endif

#endif
