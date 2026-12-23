// RebornHoldVideoDownload: press and hold a video in X to download it, the way holding a
// photo offers to save it.
//
// NeoFreeBird 7.5.0 only offers video downloads from a post's ••• menu, and X uses
// press-and-hold on a full-screen video for fast-forward (or its playback settings
// tray). This sends press-and-hold on a video to NeoFreeBird's own download menu
// (-[DownloadInlineButton presentDownloadOptionsForMediaEntities:], the one the •••
// menu opens: quality picker, "Download all videos", progress), in two places:
//
//   - the full-screen viewer: X's long-press plugin views on the video page
//     (ImmersiveLongPressFastForwardPluginView / ImmersiveLongPressSettingsPluginView,
//     -handleLongPress:). The post comes from the viewer's post overlay
//     (ImmersiveCardView -status) on the same page.
//   - videos in the timeline: -[T1InlineMediaView _t1_longPressAction], with the
//     video from viewModel.playerSessionSource.primaryMediaInfo.mediaEntity.
//
// Whenever the post or NeoFreeBird can't be found, X's own behaviour runs unchanged.
// Class and selector names were read from X 12.53 (T1Twitter.framework) and
// NeoFreeBird 7.5.0 (BHTwitter.dylib). Built into this fork's NeoFreeBird (Makefile
// compiles every .m under src). Plain Objective-C runtime swizzling, no Substrate.
// Logs to os_log subsystem "xvideoholddownload".

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <os/log.h>

static os_log_t XVHLog(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ log = os_log_create("xvideoholddownload", "hold"); });
    return log;
}

// TFSTwitterEntityMedia.mediaType: 2 = video, 3 = animated GIF (NeoFreeBird's own test).
static BOOL XVHIsVideo(id media) {
    if (![media respondsToSelector:@selector(mediaType)]) return NO;
    NSInteger type = ((NSInteger (*)(id, SEL))objc_msgSend)(media, @selector(mediaType));
    return type == 2 || type == 3;
}

static id XVHSend(id target, SEL sel) {
    if (!target || ![target respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL))objc_msgSend)(target, sel);
}

// status.entities.media, as NeoFreeBird's ••• menu reads it.
static NSArray* XVHMediaOfStatus(id status) {
    NSArray* media = XVHSend(XVHSend(status, @selector(entities)), @selector(media));
    return [media isKindOfClass:[NSArray class]] ? media : nil;
}

static BOOL XVHHasVideo(NSArray* media) {
    for (id item in media) {
        if (XVHIsVideo(item)) return YES;
    }
    return NO;
}

// Opens NeoFreeBird's download menu for these media. NO if NeoFreeBird isn't there.
static BOOL XVHPresentDownload(UIView* from, NSArray* media) {
    static Class downloaderClass;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ downloaderClass = objc_getClass("DownloadInlineButton"); });
    SEL present = @selector(presentDownloadOptionsForMediaEntities:);
    if (!downloaderClass || ![downloaderClass instancesRespondToSelector:present]) {
        os_log_error(XVHLog(), "NeoFreeBird's downloader is missing");
        return NO;
    }
    // NeoFreeBird keeps one downloader per screen; it shows the download progress,
    // so it has to outlive this call. Keep one on the view's window the same way.
    UIWindow* window = from.window;
    static char kDownloaderKey;
    id downloader = window ? objc_getAssociatedObject(window, &kDownloaderKey) : nil;
    if (!downloader) {
        downloader = [downloaderClass new];
        if (window) objc_setAssociatedObject(window, &kDownloaderKey, downloader, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    [[[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleMedium] impactOccurred];
    ((void (*)(id, SEL, NSArray*))objc_msgSend)(downloader, present, media);
    os_log(XVHLog(), "opened the download menu for %lu media", (unsigned long)media.count);
    return YES;
}

// The gesture we took over: later states of it (changed/ended) must not reach X,
// which would otherwise finish a fast-forward that never started.
static char kTakenOverKey;
static BOOL XVHTakenOver(UIGestureRecognizer* g) {
    return g && [objc_getAssociatedObject(g, &kTakenOverKey) boolValue];
}
static void XVHSetTakenOver(UIGestureRecognizer* g, BOOL value) {
    if (g) objc_setAssociatedObject(g, &kTakenOverKey, value ? @YES : nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

#pragma mark - Full-screen viewer

static Class XVHCardViewClass(void) {
    static Class cls;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ cls = objc_getClass("_TtC14T1TwitterSwift17ImmersiveCardView"); });
    return cls;
}

static void XVHCollectCards(UIView* view, Class cardClass, NSMutableArray* out, NSUInteger depth) {
    if (depth > 12 || view.hidden || view.alpha < 0.01) return;
    if ([view isKindOfClass:cardClass]) {
        [out addObject:view];
        return;
    }
    for (UIView* sub in view.subviews)
        XVHCollectCards(sub, cardClass, out, depth + 1);
}

// The post overlay that belongs to the pressed page: walk up from the pressed view
// and take the first ancestor that holds a post overlay; if it holds several (one
// per page), take the one that overlaps the pressed view the most on screen.
static id XVHStatusNear(UIView* pressed) {
    Class cardClass = XVHCardViewClass();
    if (!cardClass || !pressed.window) return nil;
    CGRect pressedRect = [pressed convertRect:pressed.bounds toView:nil];
    for (UIView* ancestor = pressed.superview; ancestor; ancestor = ancestor.superview) {
        NSMutableArray* cards = [NSMutableArray array];
        XVHCollectCards(ancestor, cardClass, cards, 0);
        if (cards.count == 0) continue;
        UIView* best = nil;
        CGFloat bestArea = -1;
        for (UIView* card in cards) {
            if (!card.window) continue;
            CGRect overlap = CGRectIntersection([card convertRect:card.bounds toView:nil], pressedRect);
            CGFloat area = CGRectIsNull(overlap) ? 0 : overlap.size.width * overlap.size.height;
            if (area > bestArea) {
                best = card;
                bestArea = area;
            }
        }
        if (cards.count > 1 && bestArea <= 0) {
            os_log(XVHLog(), "found %lu post overlays, none on the pressed page", (unsigned long)cards.count);
            return nil;
        }
        return XVHSend(best, @selector(status));
    }
    return nil;
}

static BOOL XVHHandleViewerPress(UIView* plugin, UILongPressGestureRecognizer* g) {
    NSArray* media = XVHMediaOfStatus(XVHStatusNear(plugin));
    if (!XVHHasVideo(media)) {
        os_log(XVHLog(), "full-screen hold: no video post found, keeping X's behaviour");
        return NO;
    }
    return XVHPresentDownload(plugin, media);
}

// One original IMP per plugin class (both have their own -handleLongPress:).
static IMP sOrigFastForward, sOrigSettings;

static void XVHViewerHold(id self, SEL _cmd, UILongPressGestureRecognizer* g, IMP orig) {
    UIGestureRecognizer* gesture = [g isKindOfClass:[UIGestureRecognizer class]] ? g : nil;
    if (gesture.state == UIGestureRecognizerStateBegan) {
        XVHSetTakenOver(gesture, NO);
        if ([self isKindOfClass:[UIView class]] && XVHHandleViewerPress(self, (UILongPressGestureRecognizer*)gesture)) {
            XVHSetTakenOver(gesture, YES);
            return;
        }
    } else if (XVHTakenOver(gesture)) {
        if (gesture.state != UIGestureRecognizerStateChanged) XVHSetTakenOver(gesture, NO);
        return;
    }
    ((void (*)(id, SEL, id))orig)(self, _cmd, g);
}

static void XVHFastForwardHold(id self, SEL _cmd, id g) { XVHViewerHold(self, _cmd, g, sOrigFastForward); }
static void XVHSettingsHold(id self, SEL _cmd, id g) { XVHViewerHold(self, _cmd, g, sOrigSettings); }

#pragma mark - Timeline videos

static IMP sOrigInlineHold;

static void XVHInlineHold(id self, SEL _cmd) {
    UIGestureRecognizer* gesture = XVHSend(self, @selector(longPressGestureRecognizer));
    if (![gesture isKindOfClass:[UIGestureRecognizer class]]) gesture = nil;
    if (gesture.state == UIGestureRecognizerStateBegan) {
        XVHSetTakenOver(gesture, NO);
        id source = XVHSend(XVHSend(self, @selector(viewModel)), @selector(playerSessionSource));
        id media = XVHSend(XVHSend(source, @selector(primaryMediaInfo)), @selector(mediaEntity));
        if (XVHIsVideo(media) && XVHPresentDownload(self, @[media])) {
            XVHSetTakenOver(gesture, YES);
            return;
        }
        os_log(XVHLog(), "timeline hold: no video found, keeping X's behaviour");
    } else if (XVHTakenOver(gesture)) {
        if (gesture.state != UIGestureRecognizerStateChanged) XVHSetTakenOver(gesture, NO);
        return;
    }
    ((void (*)(id, SEL))sOrigInlineHold)(self, _cmd);
}

#pragma mark - Install

static void XVHSwizzle(const char* className, SEL sel, IMP replacement, IMP* original) {
    Class cls = objc_getClass(className);
    Method m = cls ? class_getInstanceMethod(cls, sel) : NULL;
    if (!m) {
        os_log_error(XVHLog(), "missing %{public}s %{public}s", className, sel_getName(sel));
        return;
    }
    *original = method_setImplementation(m, replacement);
}

__attribute__((constructor)) static void XVHInit(void) {
    XVHSwizzle("_TtC14T1TwitterSwift39ImmersiveLongPressFastForwardPluginView", @selector(handleLongPress:),
               (IMP)XVHFastForwardHold, &sOrigFastForward);
    XVHSwizzle("_TtC14T1TwitterSwift36ImmersiveLongPressSettingsPluginView", @selector(handleLongPress:),
               (IMP)XVHSettingsHold, &sOrigSettings);
    XVHSwizzle("T1InlineMediaView", NSSelectorFromString(@"_t1_longPressAction"), (IMP)XVHInlineHold,
               &sOrigInlineHold);
    os_log(XVHLog(), "XVideoHoldDownload loaded");
}
