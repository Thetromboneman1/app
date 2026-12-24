// What the tests expect from Apple's Foundation and GNUstep's doesn't have.
// The xcrun from setup-tests.sh includes this before every Objective-C file.
#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>

#ifndef __unused
#define __unused __attribute__((unused))
#endif

typedef double CFAbsoluteTime;
static inline CFAbsoluteTime CFAbsoluteTimeGetCurrent(void) {
    return [NSDate timeIntervalSinceReferenceDate];
}

@interface NSString (NFBLocaleCase)
- (NSString*)lowercaseStringWithLocale:(NSLocale*)locale;
- (NSString*)uppercaseStringWithLocale:(NSLocale*)locale;
@end

// Apple also reads .strings files here, in UTF-8 or UTF-16. GNUstep has a separate
// method for them.
@interface NFBPropertyListSerialization : NSPropertyListSerialization
@end

// GNUstep's NSURLSession always goes to the network. This stand-in hands each
// request to the configuration's protocolClasses instead, as Apple's does. It
// can't show that Apple's own tasks accept a replaced request; only a Mac can.
@interface NFBSessionConfiguration : NSObject
+ (instancetype)ephemeralSessionConfiguration;
@property (nonatomic, copy) NSArray<Class>* protocolClasses;
@end

@interface NFBSession : NSObject
+ (instancetype)sessionWithConfiguration:(NFBSessionConfiguration*)configuration;
- (NSURLSessionDataTask*)dataTaskWithURL:(NSURL*)url
                       completionHandler:(void (^)(NSData*, NSURLResponse*, NSError*))handler;
@end

#define NSPropertyListSerialization NFBPropertyListSerialization
#define NSURLSessionConfiguration   NFBSessionConfiguration
#define NSURLSession                NFBSession
#endif
