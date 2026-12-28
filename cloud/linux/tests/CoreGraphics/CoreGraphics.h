// The few CoreGraphics names the tests use, as on a 64-bit Mac.
#pragma once

typedef double CGFloat;
typedef struct CGSize {
    CGFloat width;
    CGFloat height;
} CGSize;

static const CGSize CGSizeZero = {0, 0};

static inline CGSize CGSizeMake(CGFloat width, CGFloat height) {
    return (CGSize){width, height};
}
