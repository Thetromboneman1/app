#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// The storage behind a Swift [ImmersiveCardViewModelProtocol]: a heap object
// header, the count, the capacity, then two words per element.
typedef struct {
    void* card;
    void* witness;
} BHTCardElement;

typedef struct {
    void* isa;
    uint64_t refCounts;
    int64_t count;
    uint64_t capacityAndFlags;
} BHTCardBuffer;

static inline BHTCardElement* BHTCardElements(BHTCardBuffer* buffer) {
    return (BHTCardElement*)(buffer + 1);
}

// Whether every reference to the buffer comes from the coordinator's own arrays.
// Editing a buffer that anything else shares would change that array too.
static inline bool BHTCanEditCardBuffer(const BHTCardBuffer* buffer,
                                        BHTCardBuffer* const* owned, size_t ownedCount,
                                        size_t retainCount) {
    size_t references = 0;
    for (size_t i = 0; i < ownedCount; i++) {
        references += owned[i] == buffer;
    }
    return references > 0 && references == retainCount;
}

static inline bool BHTHasPromotedCard(BHTCardBuffer* buffer, bool (*isPromoted)(void*)) {
    for (int64_t i = 0; i < buffer->count; i++) {
        if (isPromoted(BHTCardElements(buffer)[i].card)) {
            return true;
        }
    }
    return false;
}

static inline void BHTRemovePromotedCards(BHTCardBuffer* buffer, bool (*isPromoted)(void*),
                                          void (*releaseCard)(void*)) {
    BHTCardElement* elements = BHTCardElements(buffer);
    int64_t kept = 0;
    for (int64_t i = 0; i < buffer->count; i++) {
        BHTCardElement element = elements[i];
        if (isPromoted(element.card)) {
            releaseCard(element.card);
            continue;
        }
        elements[kept++] = element;
    }
    buffer->count = kept;
}
