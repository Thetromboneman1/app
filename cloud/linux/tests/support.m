// Implements prefix.h. Linked into every Objective-C test on Linux.
#include <unicode/ustring.h>

typedef int32_t (*CaseMapper)(UChar*, int32_t, const UChar*, int32_t, const char*, UErrorCode*);

// ICU's locale-aware mapping, which is what Apple's Foundation uses too.
static NSString* MapCase(NSString* string, NSLocale* locale, CaseMapper map) {
    NSUInteger length = string.length;
    NSMutableData* source = [NSMutableData dataWithLength:(length + 1) * sizeof(UChar)];
    [string getCharacters:source.mutableBytes range:NSMakeRange(0, length)];
    NSMutableData* result = [NSMutableData dataWithLength:(length * 3 + 1) * sizeof(UChar)];
    UErrorCode error = U_ZERO_ERROR;
    int32_t mapped = map(result.mutableBytes, (int32_t)(length * 3 + 1), source.bytes, (int32_t)length,
                         locale.localeIdentifier.UTF8String ?: "", &error);
    NSCAssert(U_SUCCESS(error), @"ICU case mapping failed: %s", u_errorName(error));
    return [NSString stringWithCharacters:result.bytes length:mapped];
}

@implementation NSString (NFBLocaleCase)
- (NSString*)lowercaseStringWithLocale:(NSLocale*)locale {
    return MapCase(self, locale, u_strToLower);
}
- (NSString*)uppercaseStringWithLocale:(NSLocale*)locale {
    return MapCase(self, locale, u_strToUpper);
}
@end

@implementation NFBPropertyListSerialization
+ (id)propertyListWithData:(NSData*)data
                   options:(NSPropertyListReadOptions)options
                    format:(NSPropertyListFormat*)format
                     error:(NSError**)error {
    id result = [super propertyListWithData:data options:options format:format error:error];
    if (result || !data.length) return result;
    const uint8_t* bytes = data.bytes;
    BOOL utf16 = data.length >= 2 && ((bytes[0] == 0xff && bytes[1] == 0xfe) || (bytes[0] == 0xfe && bytes[1] == 0xff));
    NSString* text = [[NSString alloc] initWithData:data encoding:utf16 ? NSUTF16StringEncoding : NSUTF8StringEncoding];
    @try {
        return [text propertyListFromStringsFileFormat];
    } @catch (NSException* exception) {
        return nil;
    }
}
@end

@implementation NFBSessionConfiguration
+ (instancetype)ephemeralSessionConfiguration {
    return [self new];
}
@end

@interface NFBDataTask : NSURLSessionDataTask <NSURLProtocolClient>
@property (atomic, copy) NSURLRequest* original;
@property (atomic, strong) NSURLRequest* current;
@property (atomic, assign) NSURLSessionTaskState taskState;
@property (nonatomic, copy) NSArray<Class>* protocolClasses;
@property (nonatomic, copy) void (^handler)(NSData*, NSURLResponse*, NSError*);
@property (nonatomic, strong) NSURLProtocol* protocol;
@property (nonatomic, strong) NSURLResponse* received;
@property (nonatomic, strong) NSMutableData* body;
@end

@implementation NFBDataTask
- (NSURLRequest*)originalRequest {
    return self.original;
}
- (NSURLRequest*)currentRequest {
    return self.current;
}
- (void)setOriginalRequest:(NSURLRequest*)request {
    self.original = request;
}
- (void)setCurrentRequest:(NSURLRequest*)request {
    self.current = request;
}
- (NSURLSessionTaskState)state {
    return self.taskState;
}

- (void)finishWithError:(NSError*)error {
    void (^handler)(NSData*, NSURLResponse*, NSError*);
    @synchronized(self) {
        handler = self.handler;
        self.handler = nil;
        self.taskState = NSURLSessionTaskStateCompleted;
    }
    if (handler) handler(error ? nil : self.body, error ? nil : self.received, error);
}

- (void)resume {
    @synchronized(self) {
        if (self.taskState != NSURLSessionTaskStateSuspended) return;
        self.taskState = NSURLSessionTaskStateRunning;
    }
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        NSURLRequest* request = self.current;
        for (Class protocolClass in self.protocolClasses) {
            if (![protocolClass canInitWithRequest:request]) continue;
            self.protocol = [[protocolClass alloc] initWithRequest:[protocolClass canonicalRequestForRequest:request]
                                                    cachedResponse:nil
                                                            client:self];
            [self.protocol startLoading];
            return;
        }
        [self finishWithError:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorUnsupportedURL userInfo:nil]];
    });
}

- (void)cancel {
    @synchronized(self) {
        if (self.taskState == NSURLSessionTaskStateCompleted) return;
        self.taskState = NSURLSessionTaskStateCanceling;
    }
    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        [self.protocol stopLoading];
        [self finishWithError:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorCancelled userInfo:nil]];
    });
}

- (void)URLProtocol:(NSURLProtocol*)protocol didReceiveResponse:(NSURLResponse*)response cacheStoragePolicy:(NSURLCacheStoragePolicy)policy {
    self.received = response;
}
- (void)URLProtocol:(NSURLProtocol*)protocol didLoadData:(NSData*)data {
    [self.body appendData:data];
}
- (void)URLProtocolDidFinishLoading:(NSURLProtocol*)protocol {
    [self finishWithError:nil];
}
- (void)URLProtocol:(NSURLProtocol*)protocol didFailWithError:(NSError*)error {
    [self finishWithError:error];
}
- (void)URLProtocol:(NSURLProtocol*)protocol cachedResponseIsValid:(NSCachedURLResponse*)response {
}
- (void)URLProtocol:(NSURLProtocol*)protocol wasRedirectedToRequest:(NSURLRequest*)request redirectResponse:(NSURLResponse*)response {
}
- (void)URLProtocol:(NSURLProtocol*)protocol didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge*)challenge {
}
- (void)URLProtocol:(NSURLProtocol*)protocol didCancelAuthenticationChallenge:(NSURLAuthenticationChallenge*)challenge {
}
@end

@implementation NFBSession {
    NFBSessionConfiguration* _configuration;
}
+ (instancetype)sessionWithConfiguration:(NFBSessionConfiguration*)configuration {
    NFBSession* session = [self new];
    session->_configuration = configuration;
    return session;
}
- (NSURLSessionDataTask*)dataTaskWithURL:(NSURL*)url
                       completionHandler:(void (^)(NSData*, NSURLResponse*, NSError*))handler {
    NFBDataTask* task = [NFBDataTask new];
    task.original = task.current = [NSURLRequest requestWithURL:url];
    task.taskState = NSURLSessionTaskStateSuspended;
    task.protocolClasses = _configuration.protocolClasses;
    task.body = [NSMutableData data];
    task.handler = handler;
    return task;
}
@end
