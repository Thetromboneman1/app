// RebornShareMediaOnly: X (Twitter) shares show only the post's picture or video in Messages.
//
// x.com gives link previews the title "Name (@handle)" plus "N likes · N replies",
// and X attaches its own link card (X icon, x.com) to every share. Both show under
// the picture in Messages. This rewrites post links that X shares or copies to
// d.fixupx.com, which redirects straight to the post's media file (a post with no
// media gets a plain name-and-text preview), and drops X's own link card so
// Messages builds the preview from the rewritten link.
//
// Built into this fork's NeoFreeBird (Makefile compiles every .m under src).
// Plain Objective-C runtime swizzling in its own constructor, independent of
// NeoFreeBird's settings. Logs to os_log subsystem "xsharemedia".

#import <Foundation/Foundation.h>
#import <LinkPresentation/LinkPresentation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <os/log.h>

static os_log_t XSMLog(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ log = os_log_create("xsharemedia", "share"); });
    return log;
}

// https://x.com/<user>/status/<id>..., twitter.com, www./mobile., /i/status, /i/web/status,
// /statuses/; anything after the id (photo/1, ?s=20&t=...) is dropped.
static NSRegularExpression* XSMPattern(void) {
    static NSRegularExpression* re;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        re = [NSRegularExpression
            regularExpressionWithPattern:@"https?://(?:www\\.|mobile\\.)?(?:x|twitter)\\.com/(?:i/web|i|([A-Za-z0-9_]{1,15}))/status(?:es)?/([0-9]{1,25})[^\\s]*"
                                 options:NSRegularExpressionCaseInsensitive
                                   error:NULL];
    });
    return re;
}

static NSString* XSMRewriteString(NSString* text) {
    if (![text isKindOfClass:[NSString class]] || text.length == 0) return text;
    NSMutableString* out = [text mutableCopy];
    NSArray<NSTextCheckingResult*>* matches = [XSMPattern() matchesInString:text
                                                                    options:0
                                                                      range:NSMakeRange(0, text.length)];
    for (NSTextCheckingResult* m in matches.reverseObjectEnumerator) {
        NSRange user = [m rangeAtIndex:1], status = [m rangeAtIndex:2];
        NSString* who = user.location == NSNotFound ? @"i" : [text substringWithRange:user];
        NSString* link = [NSString stringWithFormat:@"https://d.fixupx.com/%@/status/%@", who,
                                                    [text substringWithRange:status]];
        [out replaceCharactersInRange:m.range withString:link];
    }
    if (matches.count) os_log(XSMLog(), "rewrote %lu post link(s)", (unsigned long)matches.count);
    return out;
}

static id XSMRewriteValue(id value) {
    if ([value isKindOfClass:[NSURL class]]) {
        NSURL* url = value;
        if (url.isFileURL) return value;
        NSString* rewritten = XSMRewriteString(url.absoluteString);
        return [rewritten isEqualToString:url.absoluteString] ? value : ([NSURL URLWithString:rewritten] ?: value);
    }
    if ([value isKindOfClass:[NSString class]]) return XSMRewriteString(value);
    return value;
}

static BOOL XSMIsRewritten(id value) {
    NSString* s = [value isKindOfClass:[NSURL class]] ? [value absoluteString] : value;
    return [s isKindOfClass:[NSString class]] && [s containsString:@"d.fixupx.com/"];
}

// Wraps X's own UIActivityItemSource: same items with post links rewritten, and no
// link card of X's when the shared item became a d.fixupx.com link.
@interface XSMItemSource : NSObject <UIActivityItemSource>
@property (nonatomic, strong) id<UIActivityItemSource> inner;
@end

@implementation XSMItemSource
- (id)activityViewControllerPlaceholderItem:(UIActivityViewController*)vc {
    return XSMRewriteValue([self.inner activityViewControllerPlaceholderItem:vc]);
}
- (id)activityViewController:(UIActivityViewController*)vc itemForActivityType:(UIActivityType)type {
    return XSMRewriteValue([self.inner activityViewController:vc itemForActivityType:type]);
}
- (NSString*)activityViewController:(UIActivityViewController*)vc subjectForActivityType:(UIActivityType)type {
    if (![self.inner respondsToSelector:_cmd]) return @"";
    return [self.inner activityViewController:vc subjectForActivityType:type];
}
- (NSString*)activityViewController:(UIActivityViewController*)vc dataTypeIdentifierForActivityType:(UIActivityType)type {
    if (![self.inner respondsToSelector:_cmd]) return nil;
    return [self.inner activityViewController:vc dataTypeIdentifierForActivityType:type];
}
- (UIImage*)activityViewController:(UIActivityViewController*)vc
     thumbnailImageForActivityType:(UIActivityType)type
                     suggestedSize:(CGSize)size {
    if (![self.inner respondsToSelector:_cmd]) return nil;
    return [self.inner activityViewController:vc thumbnailImageForActivityType:type suggestedSize:size];
}
- (LPLinkMetadata*)activityViewControllerLinkMetadata:(UIActivityViewController*)vc API_AVAILABLE(ios(13.0)) {
    if (XSMIsRewritten([self activityViewControllerPlaceholderItem:vc])) {
        os_log(XSMLog(), "dropped X's link card");
        return nil;
    }
    if (![self.inner respondsToSelector:_cmd]) return nil;
    return [self.inner activityViewControllerLinkMetadata:vc];
}
@end

static NSArray* XSMRewriteItems(NSArray* items) {
    if (![items isKindOfClass:[NSArray class]]) return items;
    NSMutableArray* out = [NSMutableArray arrayWithCapacity:items.count];
    for (id item in items) {
        if ([item isKindOfClass:[NSURL class]] || [item isKindOfClass:[NSString class]]) {
            [out addObject:XSMRewriteValue(item)];
        } else if ([item conformsToProtocol:@protocol(UIActivityItemSource)]) {
            XSMItemSource* wrap = [XSMItemSource new];
            wrap.inner = item;
            [out addObject:wrap];
        } else {
            [out addObject:item];
        }
    }
    return out;
}

static void XSMSwizzle(Class cls, SEL sel, IMP replacement, IMP* original) {
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) {
        os_log_error(XSMLog(), "missing %{public}s", sel_getName(sel));
        return;
    }
    *original = method_setImplementation(m, replacement);
}

static id (*origInitItems)(id, SEL, NSArray*, NSArray*);
static id XSMInitItems(id self, SEL _cmd, NSArray* items, NSArray* activities) {
    return origInitItems(self, _cmd, XSMRewriteItems(items), activities);
}

// "Copy link" goes through the pasteboard; only a bare post link is rewritten.
static void (*origSetString)(id, SEL, NSString*);
static void XSMSetString(id self, SEL _cmd, NSString* string) {
    NSString* trimmed = [string stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    BOOL bareLink = trimmed.length && [XSMPattern() rangeOfFirstMatchInString:trimmed
                                                                      options:NSMatchingAnchored
                                                                        range:NSMakeRange(0, trimmed.length)]
                                              .length == trimmed.length;
    origSetString(self, _cmd, bareLink ? XSMRewriteString(trimmed) : string);
}

static void (*origSetURL)(id, SEL, NSURL*);
static void XSMSetURL(id self, SEL _cmd, NSURL* url) {
    origSetURL(self, _cmd, XSMRewriteValue(url));
}

__attribute__((constructor)) static void XSMInit(void) {
    XSMSwizzle([UIActivityViewController class], @selector(initWithActivityItems:applicationActivities:),
               (IMP)XSMInitItems, (IMP*)&origInitItems);
    XSMSwizzle([UIPasteboard class], @selector(setString:), (IMP)XSMSetString, (IMP*)&origSetString);
    XSMSwizzle([UIPasteboard class], @selector(setURL:), (IMP)XSMSetURL, (IMP*)&origSetURL);
    os_log(XSMLog(), "XShareMedia loaded");
}
