#import "YTMUWGCore.h"
#import "YTMUWGBridge.h"
#import <Network/Network.h>
#import <Security/Security.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <netinet/in.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <sys/socket.h>
#import <unistd.h>

typedef NS_ENUM(NSInteger, YTMUWGEngineState) {
    YTMUWGEngineStateOff = 0,
    YTMUWGEngineStateWaitingProfile,
    YTMUWGEngineStateStarting,
    YTMUWGEngineStateRunning,
    YTMUWGEngineStateFailed,
};

static NSString *const kDefaultsKey = @"YTMUWireGuard";
static NSString *const kSandboxDirName = @"YTMUWireGuard";
static NSString *const kProfileFileName = @"profile.conf";

#pragma mark - State

static atomic_int gState = YTMUWGEngineStateOff;
static BOOL gActive;              // hooks installed in this launch
static int gPort = -1;            // local proxy port (fixed for the launch)
static int gListenerFD = -1;      // reserved socket handed to Go on start
static char gUser[33], gPass[33]; // per-launch random proxy credentials
static dispatch_queue_t gQueue;

BOOL YTMUWGActiveThisLaunch(void) { return gActive; }

#pragma mark - Settings

static NSDictionary *SettingsDict(void) {
    NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryForKey:kDefaultsKey];
    return [d isKindOfClass:NSDictionary.class] ? d : @{};
}

static void SetSetting(NSString *key, id value) {
    NSMutableDictionary *d = [SettingsDict() mutableCopy];
    d[key] = value;
    [[NSUserDefaults standardUserDefaults] setObject:d forKey:kDefaultsKey];
}

BOOL YTMUWGSettingEnabled(void) {
    return [SettingsDict()[@"enabled"] boolValue];
}
void YTMUWGSetSettingEnabled(BOOL enabled) { SetSetting(@"enabled", @(enabled)); }

static BOOL YTMUMasterEnabled(void) {
    NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryForKey:@"YTMUltimate"];
    id v = [d isKindOfClass:NSDictionary.class] ? d[@"YTMUltimateIsEnabled"] : nil;
    return v ? [v boolValue] : YES;
}

NSString *YTMUWGAppVersion(void) {
    id v = [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    return [v isKindOfClass:NSString.class] ? v : @"?";
}

#pragma mark - iOS 17 proxy API (resolved at runtime; the repo builds with the iOS 16.5 SDK)

typedef void *(*CreateSocksFn)(void *endpoint);
typedef void (*SetUserPassFn)(void *config, const char *user, const char *pass);
typedef void (*SetFailoverFn)(void *config, bool allowed);
typedef bool (*GetFailoverFn)(void *config);
static CreateSocksFn pCreateSocks;
static SetUserPassFn pSetUserPass;
static SetFailoverFn pSetFailover;
static GetFailoverFn pGetFailover;
static SEL sSetProxyConfigurations, sProxyConfigurations;

BOOL YTMUWGIsSupportedOS(void) {
    static BOOL supported;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSOperatingSystemVersion minimum = {17, 0, 0};
        if ([NSProcessInfo.processInfo isOperatingSystemAtLeastVersion:minimum]) {
            dlopen("/System/Library/Frameworks/Network.framework/Network", RTLD_LAZY);
            pCreateSocks = (CreateSocksFn)dlsym(RTLD_DEFAULT, "nw_proxy_config_create_socksv5");
            pSetUserPass = (SetUserPassFn)dlsym(RTLD_DEFAULT, "nw_proxy_config_set_username_and_password");
            pSetFailover = (SetFailoverFn)dlsym(RTLD_DEFAULT, "nw_proxy_config_set_failover_allowed");
            pGetFailover = (GetFailoverFn)dlsym(RTLD_DEFAULT, "nw_proxy_config_get_failover_allowed");
            sSetProxyConfigurations = NSSelectorFromString(@"setProxyConfigurations:");
            sProxyConfigurations = NSSelectorFromString(@"proxyConfigurations");
            supported = pCreateSocks && pSetUserPass && pSetFailover && pGetFailover &&
                [NSURLSessionConfiguration instancesRespondToSelector:sSetProxyConfigurations] &&
                [NSURLSessionConfiguration instancesRespondToSelector:sProxyConfigurations];
        }
    });
    return supported;
}

#pragma mark - Fail-closed protocol

@interface YTMUWGBlockedURLProtocol : NSURLProtocol
@end
@implementation YTMUWGBlockedURLProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    NSString *scheme = request.URL.scheme.lowercaseString;
    return [@[@"http", @"https", @"ws", @"wss"] containsObject:scheme ?: @""];
}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request { return request; }
- (void)startLoading {
    [self.client URLProtocol:self didFailWithError:[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorNotConnectedToInternet userInfo:nil]];
}
- (void)stopLoading {}
@end

static void BlockConfiguration(NSURLSessionConfiguration *config) {
    NSArray *classes = config.protocolClasses ?: @[];
    if (![classes containsObject:YTMUWGBlockedURLProtocol.class])
        config.protocolClasses = [@[YTMUWGBlockedURLProtocol.class] arrayByAddingObjectsFromArray:classes];
}

static id CreateProxyConfig(void) {
    char port[8];
    snprintf(port, sizeof(port), "%d", gPort);
    nw_endpoint_t endpoint = nw_endpoint_create_host("127.0.0.1", port);
    id proxy = endpoint ? (__bridge_transfer id)pCreateSocks((__bridge void *)endpoint) : nil;
    if (proxy) pSetUserPass((__bridge void *)proxy, gUser, gPass);
    return proxy;
}

static void ApplyProxy(NSURLSessionConfiguration *config) {
    if (!gActive || ![config isKindOfClass:NSURLSessionConfiguration.class]) return;
    @try {
        id proxy = CreateProxyConfig();
        if (!proxy) {
            BlockConfiguration(config);
            return;
        }
        pSetFailover((__bridge void *)proxy, false);
        config.connectionProxyDictionary = nil;
        ((void (*)(id, SEL, id))objc_msgSend)(config, sSetProxyConfigurations, @[proxy]);
    } @catch (NSException *exception) {
        BlockConfiguration(config);
    }
}

#pragma mark - Hooks

static IMP ReplaceMethod(Class cls, SEL sel, IMP replacement) {
    Method method = class_getInstanceMethod(cls, sel);
    if (!method) return NULL;
    IMP original = method_getImplementation(method);
    if (!class_addMethod(cls, sel, replacement, method_getTypeEncoding(method)))
        original = method_setImplementation(class_getInstanceMethod(cls, sel), replacement);
    return original;
}

static id (*origDefault)(id, SEL);
static id (*origEphemeral)(id, SEL);
static id (*origBackground)(id, SEL, id);
static id (*origSession)(id, SEL, id);
static id (*origSessionDelegate)(id, SEL, id, id, id);
static id (*origShared)(id, SEL);
static void (*origSetHTTP3)(id, SEL, BOOL);
static BOOL (*origGetHTTP3)(id, SEL);
static id (*origDataURL)(id, SEL, id);
static id (*origDataURLOptions)(id, SEL, id, NSUInteger, NSError **);

static id HookDefault(id self, SEL _cmd) {
    NSURLSessionConfiguration *c = origDefault(self, _cmd);
    ApplyProxy(c);
    return c;
}
static id HookEphemeral(id self, SEL _cmd) {
    NSURLSessionConfiguration *c = origEphemeral(self, _cmd);
    ApplyProxy(c);
    return c;
}
static id HookBackground(id self, SEL _cmd, id identifier) {
    NSURLSessionConfiguration *c = origBackground(self, _cmd, identifier);
    ApplyProxy(c);
    return c;
}
static id HookSession(id self, SEL _cmd, NSURLSessionConfiguration *config) {
    NSURLSessionConfiguration *copy = [config copy];
    ApplyProxy(copy);
    return origSession(self, _cmd, copy);
}
static id HookSessionDelegate(id self, SEL _cmd, NSURLSessionConfiguration *config, id delegate, id queue) {
    NSURLSessionConfiguration *copy = [config copy];
    ApplyProxy(copy);
    return origSessionDelegate(self, _cmd, copy, delegate, queue);
}
static id HookShared(id self, SEL _cmd) {
    static NSURLSession *session;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        session = [NSURLSession sessionWithConfiguration:[NSURLSessionConfiguration defaultSessionConfiguration]];
    });
    return session;
}
static void HookSetHTTP3(id self, SEL _cmd, BOOL value) {
    origSetHTTP3(self, _cmd, NO);
}
static BOOL HookGetHTTP3(id self, SEL _cmd) { return NO; }

static BOOL IsWebURL(id url) {
    if (![url isKindOfClass:NSURL.class]) return NO;
    NSString *scheme = [url scheme].lowercaseString;
    return [scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"];
}

static NSData *TunnelFetch(NSURL *url, NSError **outError) {
    static NSURLSession *session;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSURLSessionConfiguration *c = [NSURLSessionConfiguration defaultSessionConfiguration];
        c.timeoutIntervalForRequest = 30;
        c.timeoutIntervalForResource = 120;
        NSOperationQueue *queue = [NSOperationQueue new];
        queue.maxConcurrentOperationCount = 4;
        session = [NSURLSession sessionWithConfiguration:c delegate:nil delegateQueue:queue];
    });
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block NSData *result;
    __block NSError *failure;
    [[session dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : 0;
        if (!error && status >= 200 && status < 300) result = data ?: [NSData data];
        else failure = error ?: [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorBadServerResponse userInfo:nil];
        dispatch_semaphore_signal(done);
    }] resume];
    if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 125 * NSEC_PER_SEC)))
        failure = [NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorTimedOut userInfo:nil];
    if (!result && outError) *outError = failure;
    return result;
}

static id MutableIfNeeded(id cls, NSData *data) {
    if (!data) return nil;
    return [cls isSubclassOfClass:NSMutableData.class] ? [data mutableCopy] : data;
}
static id HookDataURL(id self, SEL _cmd, id url) {
    if (!IsWebURL(url)) return origDataURL(self, _cmd, url);
    return MutableIfNeeded(self, TunnelFetch(url, NULL));
}
static id HookDataURLOptions(id self, SEL _cmd, id url, NSUInteger options, NSError **error) {
    if (!IsWebURL(url)) return origDataURLOptions(self, _cmd, url, options, error);
    return MutableIfNeeded(self, TunnelFetch(url, error));
}

static void InstallSessionHooks(void) {
    Class configMeta = object_getClass(NSURLSessionConfiguration.class);
    Class sessionMeta = object_getClass(NSURLSession.class);
    origDefault = (void *)ReplaceMethod(configMeta, @selector(defaultSessionConfiguration), (IMP)HookDefault);
    origEphemeral = (void *)ReplaceMethod(configMeta, @selector(ephemeralSessionConfiguration), (IMP)HookEphemeral);
    origBackground = (void *)ReplaceMethod(configMeta, @selector(backgroundSessionConfigurationWithIdentifier:), (IMP)HookBackground);
    origSession = (void *)ReplaceMethod(sessionMeta, @selector(sessionWithConfiguration:), (IMP)HookSession);
    origSessionDelegate = (void *)ReplaceMethod(sessionMeta, @selector(sessionWithConfiguration:delegate:delegateQueue:), (IMP)HookSessionDelegate);
    origShared = (void *)ReplaceMethod(sessionMeta, @selector(sharedSession), (IMP)HookShared);

    SEL setHTTP3 = NSSelectorFromString(@"setAssumesHTTP3Capable:");
    SEL getHTTP3 = NSSelectorFromString(@"assumesHTTP3Capable");
    Method m = class_getInstanceMethod(NSMutableURLRequest.class, setHTTP3);
    if (m && method_getNumberOfArguments(m) == 3)
        origSetHTTP3 = (void *)ReplaceMethod(NSMutableURLRequest.class, setHTTP3, (IMP)HookSetHTTP3);
    m = class_getInstanceMethod(NSURLRequest.class, getHTTP3);
    if (m && method_getNumberOfArguments(m) == 2)
        origGetHTTP3 = (void *)ReplaceMethod(NSURLRequest.class, getHTTP3, (IMP)HookGetHTTP3);

    Class dataMeta = object_getClass(NSData.class);
    origDataURL = (void *)ReplaceMethod(dataMeta, @selector(dataWithContentsOfURL:), (IMP)HookDataURL);
    origDataURLOptions = (void *)ReplaceMethod(dataMeta, @selector(dataWithContentsOfURL:options:error:), (IMP)HookDataURLOptions);
}

#pragma mark - Sandbox Storage

static NSURL *SandboxFileURL(NSString *fileName, BOOL createDir, NSError **error) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *base = [fm URLForDirectory:NSApplicationSupportDirectory inDomain:NSUserDomainMask appropriateForURL:nil create:createDir error:error];
    if (!base) return nil;
    NSURL *dir = [base URLByAppendingPathComponent:kSandboxDirName isDirectory:YES];
    if (createDir && ![fm createDirectoryAtURL:dir withIntermediateDirectories:YES attributes:nil error:error]) {
        return nil;
    }
    return [dir URLByAppendingPathComponent:fileName isDirectory:NO];
}

static BOOL SandboxWrite(NSString *fileName, NSData *data, NSError **error) {
    NSURL *url = SandboxFileURL(fileName, YES, error);
    if (!url) return NO;
    return [data writeToURL:url options:NSDataWritingAtomic error:error];
}

static NSData *SandboxRead(NSString *fileName) {
    NSURL *url = SandboxFileURL(fileName, NO, NULL);
    if (!url) return nil;
    return [NSData dataWithContentsOfURL:url options:0 error:NULL];
}

static BOOL SandboxDelete(NSString *fileName, NSError **error) {
    NSURL *url = SandboxFileURL(fileName, NO, NULL);
    if (!url || ![NSFileManager.defaultManager fileExistsAtPath:url.path]) return YES;
    return [NSFileManager.defaultManager removeItemAtURL:url error:error];
}

static NSString *ReadProfile(void) {
    NSData *data = SandboxRead(kProfileFileName);
    if (!data.length) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

BOOL YTMUWGHasProfile(void) { return ReadProfile().length > 0; }

static NSDictionary *JSONFromGo(char *raw) {
    if (!raw) return nil;
    NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
    YTMUWGFree(raw);
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [obj isKindOfClass:NSDictionary.class] ? obj : nil;
}

NSDictionary *YTMUWGInspectProfile(NSString *text, NSString **reason) {
    NSDictionary *summary = JSONFromGo(YTMUWGInspect((char *)text.UTF8String));
    if (![summary[@"ok"] boolValue]) {
        if (reason) *reason = [summary[@"error"] isKindOfClass:NSString.class] ? summary[@"error"] : @"invalid profile";
        return nil;
    }
    return summary;
}

NSDictionary *YTMUWGStoredProfileSummary(void) {
    NSString *text = ReadProfile();
    return text ? YTMUWGInspectProfile(text, NULL) : nil;
}

BOOL YTMUWGImportProfile(NSString *text, NSString **reason) {
    if (!YTMUWGInspectProfile(text, reason)) return NO;
    NSError *err = nil;
    if (!SandboxWrite(kProfileFileName, [text dataUsingEncoding:NSUTF8StringEncoding], &err)) {
        if (reason) *reason = err.localizedDescription ?: @"sandbox write error";
        return NO;
    }
    return YES;
}

BOOL YTMUWGDeleteProfile(NSString **reason) {
    NSError *err = nil;
    if (!SandboxDelete(kProfileFileName, &err)) {
        if (reason) *reason = err.localizedDescription ?: @"sandbox delete error";
        return NO;
    }
    YTMUWGSetSettingEnabled(NO);
    return YES;
}

#pragma mark - Engine

static void StartEngine(void) {
    dispatch_async(gQueue, ^{
        YTMUWGEngineState state = (YTMUWGEngineState)atomic_load(&gState);
        if (state == YTMUWGEngineStateRunning || state == YTMUWGEngineStateFailed) return;
        NSString *profile = ReadProfile();
        if (!profile.length) {
            atomic_store(&gState, YTMUWGEngineStateWaitingProfile);
            return;
        }
        atomic_store(&gState, YTMUWGEngineStateStarting);
        int fd = gListenerFD;
        gListenerFD = -1; // ownership moves to Go
        int port = YTMUWGStart((char *)profile.UTF8String, gUser, gPass, fd, gPort);
        atomic_store(&gState, port == gPort ? YTMUWGEngineStateRunning : YTMUWGEngineStateFailed);
    });
}

void YTMUWGRequestRebind(NSString *reason) {
    if (!gActive) return;
    dispatch_async(gQueue, ^{
        YTMUWGEngineState state = (YTMUWGEngineState)atomic_load(&gState);
        if (state == YTMUWGEngineStateWaitingProfile) {
            StartEngine();
        } else if (state == YTMUWGEngineStateRunning) {
            YTMUWGRebind();
        }
    });
}

static BOOL ReserveListener(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return NO;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) || listen(fd, 256) ||
        getsockname(fd, (struct sockaddr *)&addr, &len)) {
        close(fd);
        return NO;
    }
    gListenerFD = fd;
    gPort = ntohs(addr.sin_port);
    return YES;
}

static void RandomHex(char out[33]) {
    uint8_t bytes[16];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(bytes), bytes) != errSecSuccess) arc4random_buf(bytes, sizeof(bytes));
    for (int i = 0; i < 16; i++) snprintf(out + i * 2, 3, "%02x", bytes[i]);
}

static void ObserveLifecycle(void) {
    static CFAbsoluteTime backgroundSince;
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    [center addObserverForName:@"UIApplicationDidEnterBackgroundNotification" object:nil queue:nil usingBlock:^(NSNotification *note) {
        backgroundSince = CFAbsoluteTimeGetCurrent();
    }];
    [center addObserverForName:@"UIApplicationWillEnterForegroundNotification" object:nil queue:nil usingBlock:^(NSNotification *note) {
        if (backgroundSince > 0 && CFAbsoluteTimeGetCurrent() - backgroundSince > 15) YTMUWGRequestRebind(@"foreground");
        backgroundSince = 0;
    }];
    for (NSString *name in @[@"UIApplicationDidBecomeActiveNotification", @"UIApplicationProtectedDataDidBecomeAvailable"]) {
        [center addObserverForName:name object:nil queue:nil usingBlock:^(NSNotification *note) {
            if ((YTMUWGEngineState)atomic_load(&gState) == YTMUWGEngineStateWaitingProfile) YTMUWGRequestRebind(name);
        }];
    }
    static nw_path_monitor_t monitor;
    static NSString *lastSignature;
    monitor = nw_path_monitor_create();
    nw_path_monitor_set_queue(monitor, gQueue);
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
        NSString *signature = [NSString stringWithFormat:@"%d%d%d%d", (int)nw_path_get_status(path),
            nw_path_uses_interface_type(path, nw_interface_type_wifi), nw_path_uses_interface_type(path, nw_interface_type_cellular),
            nw_path_uses_interface_type(path, nw_interface_type_wired)];
        if (lastSignature && ![signature isEqualToString:lastSignature] && nw_path_get_status(path) == nw_path_status_satisfied)
            YTMUWGRequestRebind(@"path");
        lastSignature = signature;
    });
    nw_path_monitor_start(monitor);
}

__attribute__((constructor)) static void YTMUWGInit(void) {
    @autoreleasepool {
        gQueue = dispatch_queue_create("ytmu.wireguard", DISPATCH_QUEUE_SERIAL);
        if (!YTMUWGSettingEnabled() || !YTMUMasterEnabled()) return;
        if (!YTMUWGIsSupportedOS()) return;
        RandomHex(gUser);
        RandomHex(gPass);
        if (!ReserveListener()) gPort = 1; // closed port: fail closed, never direct
        gActive = YES;
        atomic_store(&gState, YTMUWGEngineStateStarting);
        InstallSessionHooks();
        YTMUWGInstallTransportPatches();
        char proxyURL[128];
        snprintf(proxyURL, sizeof(proxyURL), "http://%s:%s@127.0.0.1:%d", gUser, gPass, gPort);
        setenv("http_proxy", proxyURL, 1);
        unsetenv("no_proxy");
        ObserveLifecycle();
        StartEngine();
    }
}
