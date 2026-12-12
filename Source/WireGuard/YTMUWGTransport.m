#import "YTMUWGCore.h"
#import <objc/message.h>
#import <objc/runtime.h>

#pragma mark - Generic helpers

static IMP Replace(Class cls, SEL sel, IMP replacement, const char *types) {
    Method method = class_getInstanceMethod(cls, sel);
    if (!method) return NULL;
    IMP original = method_getImplementation(method);
    if (!class_addMethod(cls, sel, replacement, types ?: method_getTypeEncoding(method)))
        original = method_setImplementation(class_getInstanceMethod(cls, sel), replacement);
    return original;
}

static BOOL IsBoolType(const char *t) { return !strcmp(t, "B") || !strcmp(t, "c") || !strcmp(t, "C"); }

static NSString *ReturnType(Method m) {
    char buf[32];
    method_getReturnType(m, buf, sizeof(buf));
    return [NSString stringWithUTF8String:buf];
}

#pragma mark - BOOL transport flags

typedef struct {
    const char *cls;
    const char *sel;
} BoolPatch;

static const BoolPatch kBoolPatches[] = {
    {"YTIHamplayerUrlSessionDataLoaderConfig", "useCronet"},
    {"YTIHamplayerUrlSessionDataLoaderConfig", "useCronetNative"},
    {"YTIHamplayerUrlSessionDataLoaderConfig", "assumeHTTP3Capable"},
    {"YTIOnesieConfig", "enableCronet"},
    {"YTIOnesieConfig", "enableQuic"},
    {"YTIInnerTubeUploadsConfig", "cronetEnabled"},
    {"YTIInnerTubeUploadsConfig", "cronetQuicEnabled"},
    {"YTIMediaCommonConfig", "platypusUseEnvoyNetFetch"},
    {"YTHotConfig", "onesiePlatypusUseEnvoyNetFetch"},
};
#define kBoolCount (sizeof(kBoolPatches) / sizeof(kBoolPatches[0]))

static void InstallBoolPatch(NSUInteger index) {
    BoolPatch patch = kBoolPatches[index];
    Class cls = objc_getClass(patch.cls);
    if (!cls) return;
    SEL sel = sel_registerName(patch.sel);
    Method m = class_getInstanceMethod(cls, sel);
    if (m) {
        NSString *type = ReturnType(m);
        if (!IsBoolType(type.UTF8String) || method_getNumberOfArguments(m) != 2) return;
        IMP imp = imp_implementationWithBlock(^BOOL(id self) { return NO; });
        Replace(cls, sel, imp, method_getTypeEncoding(m));
        return;
    }
    objc_property_t property = class_getProperty(cls, patch.sel);
    const char *attrs = property ? property_getAttributes(property) : NULL;
    if (!attrs || (strncmp(attrs, "TB,", 3) && strncmp(attrs, "Tc,", 3))) return;
    class_addMethod(cls, sel, imp_implementationWithBlock(^BOOL(id self) { return NO; }), "B@:");
}

#pragma mark - networkStackType

static NSDictionary<NSNumber *, NSString *> *ProtobufEnumNames(Class cls, NSString *field) {
    @try {
        SEL descriptorSel = NSSelectorFromString(@"descriptor");
        if (![cls respondsToSelector:descriptorSel]) return nil;
        id descriptor = ((id (*)(id, SEL))objc_msgSend)(cls, descriptorSel);
        SEL fieldSel = NSSelectorFromString(@"fieldWithName:");
        if (![descriptor respondsToSelector:fieldSel]) return nil;
        id fieldDescriptor = ((id (*)(id, SEL, id))objc_msgSend)(descriptor, fieldSel, field);
        SEL enumSel = NSSelectorFromString(@"enumDescriptor");
        if (![fieldDescriptor respondsToSelector:enumSel]) return nil;
        id enumDescriptor = ((id (*)(id, SEL))objc_msgSend)(fieldDescriptor, enumSel);
        SEL countSel = NSSelectorFromString(@"enumNameCount");
        SEL nameSel = NSSelectorFromString(@"getEnumNameForIndex:");
        SEL valueSel = NSSelectorFromString(@"getValue:forEnumName:");
        if (![enumDescriptor respondsToSelector:countSel] || ![enumDescriptor respondsToSelector:nameSel] ||
            ![enumDescriptor respondsToSelector:valueSel])
            return nil;
        uint32_t count = ((uint32_t (*)(id, SEL))objc_msgSend)(enumDescriptor, countSel);
        NSMutableDictionary *names = [NSMutableDictionary dictionary];
        for (uint32_t i = 0; i < count && i < 64; i++) {
            NSString *name = ((id (*)(id, SEL, uint32_t))objc_msgSend)(enumDescriptor, nameSel, i);
            int32_t value = 0;
            if ([name isKindOfClass:NSString.class] &&
                ((BOOL (*)(id, SEL, int32_t *, id))objc_msgSend)(enumDescriptor, valueSel, &value, name))
                names[@(value)] = name;
        }
        return names.count ? names : nil;
    } @catch (NSException *exception) {
        return nil;
    }
}

static NSDictionary<NSString *, NSNumber *> *VerifiedStackValues(void) {
    return @{@"9.42.2": @0};
}

static void InstallStackPatch(void) {
    Class cls = objc_getClass("YTIHamplayerUrlSessionDataLoaderConfig");
    if (!cls) return;
    SEL sel = sel_registerName("networkStackType");
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    NSString *type = ReturnType(m);
    if (![type isEqualToString:@"i"] || method_getNumberOfArguments(m) != 2) return;

    NSDictionary<NSNumber *, NSString *> *names = ProtobufEnumNames(cls, @"networkStackType");
    BOOL change = NO;
    int32_t target = 0;
    if (names) {
        for (NSNumber *value in names) {
            NSString *upper = names[value].uppercaseString;
            if ([upper containsString:@"URL_SESSION"] || [upper containsString:@"URLSESSION"]) {
                target = value.intValue;
                change = YES;
            }
        }
    } else if (VerifiedStackValues()[YTMUWGAppVersion()]) {
        target = VerifiedStackValues()[YTMUWGAppVersion()].intValue;
        change = YES;
    }
    if (!change) return;
    IMP imp = imp_implementationWithBlock(^int32_t(id self) { return target; });
    Replace(cls, sel, imp, method_getTypeEncoding(m));
}

void YTMUWGInstallTransportPatches(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        for (NSUInteger i = 0; i < kBoolCount; i++) InstallBoolPatch(i);
        InstallStackPatch();
    });
}
