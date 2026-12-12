#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

BOOL YTMUWGSettingEnabled(void);
void YTMUWGSetSettingEnabled(BOOL enabled);

BOOL YTMUWGIsSupportedOS(void);
BOOL YTMUWGActiveThisLaunch(void);

BOOL YTMUWGHasProfile(void);
NSDictionary *_Nullable YTMUWGInspectProfile(NSString *text, NSString *_Nullable *_Nullable reason);
BOOL YTMUWGImportProfile(NSString *text, NSString *_Nullable *_Nullable reason);
BOOL YTMUWGDeleteProfile(NSString *_Nullable *_Nullable reason);
NSDictionary *_Nullable YTMUWGStoredProfileSummary(void);

void YTMUWGRequestRebind(NSString *reason);

// Implemented in YTMUWGTransport.m.
void YTMUWGInstallTransportPatches(void);

// Implemented in YTMUWGCore.m; used by YTMUWGTransport.m.
NSString *YTMUWGAppVersion(void);

NS_ASSUME_NONNULL_END
