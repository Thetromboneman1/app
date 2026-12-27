#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "Hooks/Ads/ImmersiveCardBuffer.h"

// A card is a pointer into this table; ads are upper case.
static char Cards[] = "abADc";
static int Released;

static bool IsPromoted(void* card) {
    return *(char*)card >= 'A' && *(char*)card <= 'Z';
}

static void Release(void* card) {
    assert(IsPromoted(card));
    Released++;
}

typedef struct {
    BHTCardBuffer header;
    BHTCardElement elements[5];
} TestBuffer;

static TestBuffer MakeBuffer(void) {
    TestBuffer buffer = {.header = {.count = 5}};
    for (int i = 0; i < 5; i++) {
        buffer.elements[i] = (BHTCardElement){&Cards[i], (void*)(uintptr_t)(100 + i)};
    }
    Released = 0;
    return buffer;
}

int main(void) {
    // The layout Swift gives an array of class-bound existentials.
    assert(offsetof(TestBuffer, header.count) == 16);
    assert(offsetof(TestBuffer, elements) == 32);
    assert(sizeof(BHTCardElement) == 16);

    // Ads go, everything else keeps its order and its witness table.
    TestBuffer buffer = MakeBuffer();
    assert(BHTHasPromotedCard(&buffer.header, IsPromoted));
    BHTRemovePromotedCards(&buffer.header, IsPromoted, Release);
    assert(buffer.header.count == 3 && Released == 2);
    assert(buffer.elements[0].card == &Cards[0] && buffer.elements[0].witness == (void*)100);
    assert(buffer.elements[1].card == &Cards[1] && buffer.elements[1].witness == (void*)101);
    assert(buffer.elements[2].card == &Cards[4] && buffer.elements[2].witness == (void*)104);

    assert(!BHTHasPromotedCard(&buffer.header, IsPromoted));

    // X 12.51 keeps the cards in two arrays, which can share one buffer. Two
    // references are fine when both are the coordinator's own.
    BHTCardBuffer* shared[] = {&buffer.header, &buffer.header};
    assert(BHTCanEditCardBuffer(&buffer.header, shared, 2, 2));

    // Any other holder would see its array change underneath it.
    assert(!BHTCanEditCardBuffer(&buffer.header, shared, 2, 3));

    // Separate buffers are each the coordinator's only reference.
    TestBuffer other = MakeBuffer();
    BHTCardBuffer* separate[] = {&buffer.header, &other.header};
    assert(BHTCanEditCardBuffer(&buffer.header, separate, 2, 1));
    assert(!BHTCanEditCardBuffer(&buffer.header, separate, 2, 2));

    // Versions before 12.51 only have the one array.
    BHTCardBuffer* single[] = {&buffer.header, NULL};
    assert(BHTCanEditCardBuffer(&buffer.header, single, 2, 1));

    puts("Immersive card buffer tests passed.");
    return 0;
}
