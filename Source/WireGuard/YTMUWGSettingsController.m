#import "YTMUWGSettingsController.h"
#import "YTMUWGCore.h"
#import <objc/message.h>

@interface NSBundle (YTMusicUltimate)
@property (class, nonatomic, readonly) NSBundle *ytmu_defaultBundle;
@end

// Localized string with an English fallback for languages without the key.
#define WGLOC(key, fallback) [NSBundle.ytmu_defaultBundle localizedStringForKey:key value:fallback table:nil]

typedef NS_ENUM(NSInteger, WGSection) { WGSectionTunnel, WGSectionProfile, WGSectionCount };

@interface YTMUWGSettingsController () <UIDocumentPickerDelegate>
@property (nonatomic, strong) UISwitch *enabledSwitch;
@property (nonatomic, copy) NSDictionary *profile;
@end

@implementation YTMUWGSettingsController

- (instancetype)init { return [super initWithStyle:UITableViewStyleInsetGrouped]; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = WGLOC(@"WG_TITLE", @"In-app WireGuard");
    self.enabledSwitch = [UISwitch new];
    [self.enabledSwitch addTarget:self action:@selector(toggleEnabled:) forControlEvents:UIControlEventValueChanged];
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 48;
    [self reloadState];
}

- (void)reloadState {
    self.profile = YTMUWGStoredProfileSummary();
    self.enabledSwitch.on = YTMUWGSettingEnabled();
    [self.tableView reloadData];
}

- (BOOL)isKoreanUI {
    NSString *importLabel = WGLOC(@"WG_IMPORT_FILE", @"Import .conf file");
    return [importLabel rangeOfString:@"[가-힣]" options:NSRegularExpressionSearch].location != NSNotFound;
}

- (NSArray<NSArray<NSString *> *> *)profileRows {
    if (!self.profile) return @[];
    NSDictionary *p = self.profile;
    NSString *extra = [NSString stringWithFormat:@"MTU %@ · Keepalive %@ · PSK %@", p[@"mtu"],
                       [p[@"keepalive"] integerValue] ? p[@"keepalive"] : @"-",
                       [p[@"presharedKey"] boolValue] ? WGLOC(@"WG_YES", @"yes") : WGLOC(@"WG_NO", @"no")];
    NSString *endpoint = p[@"endpoint"] ?: @"-";
    if ([p[@"endpointHostname"] boolValue])
        endpoint = [endpoint stringByAppendingFormat:@"\n%@", WGLOC(@"WG_ENDPOINT_DNS", @"Host name: looked up once by the device's DNS to reach the server")];
    return @[
        @[WGLOC(@"WG_ADDRESS", @"Address"), [p[@"addresses"] componentsJoinedByString:@", "] ?: @"-"],
        @[@"DNS", [p[@"dns"] componentsJoinedByString:@", "] ?: @"-"],
        @[WGLOC(@"WG_ENDPOINT", @"Endpoint"), endpoint],
        @[WGLOC(@"WG_OPTIONS", @"Options"), extra],
    ];
}

#pragma mark - Table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return WGSectionCount; }

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    switch (section) {
        case WGSectionTunnel: return 2;
        case WGSectionProfile:
            return (NSInteger)self.profileRows.count + 2 + (self.profile ? 1 : 0);
    }
    return 0;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if (section == WGSectionProfile) return WGLOC(@"WG_SECTION_PROFILE", @"WireGuard profile");
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.textLabel.numberOfLines = 0;
    cell.detailTextLabel.numberOfLines = 0;
    cell.detailTextLabel.textColor = UIColor.secondaryLabelColor;
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    NSInteger row = indexPath.row;

    if (indexPath.section == WGSectionTunnel) {
        if (row == 0) {
            cell.textLabel.text = WGLOC(@"WG_TITLE", @"In-app WireGuard");
            cell.accessoryView = self.enabledSwitch;
            self.enabledSwitch.enabled = YTMUWGIsSupportedOS();
        } else {
            cell.textLabel.text = [self isKoreanUI] ? WGLOC(@"WG_RESTART", @"재시작") : @"Restart";
            cell.textLabel.textColor = UIColor.systemRedColor;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        }
    } else {
        NSArray *rows = self.profileRows;
        if (row < (NSInteger)rows.count) {
            cell.textLabel.text = rows[row][0];
            cell.detailTextLabel.text = rows[row][1];
        } else {
            NSInteger action = row - (NSInteger)rows.count;
            NSArray *titles = @[WGLOC(@"WG_IMPORT_FILE", @"Import .conf file"),
                                WGLOC(@"WG_IMPORT_PASTEBOARD", @"Import from clipboard"),
                                WGLOC(@"WG_DELETE_PROFILE", @"Delete profile")];
            cell.textLabel.text = titles[action];
            cell.textLabel.textColor = action == 2 ? UIColor.systemRedColor : UIColor.systemBlueColor;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        }
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == WGSectionTunnel && indexPath.row == 1) {
        [self offerRestart];
    } else if (indexPath.section == WGSectionProfile) {
        NSInteger action = indexPath.row - (NSInteger)self.profileRows.count;
        if (action == 0) [self pickFile];
        else if (action == 1) [self importText:UIPasteboard.generalPasteboard.string fromPasteboard:YES];
        else if (action == 2) [self confirmDelete];
    }
}

#pragma mark - Actions

- (void)alert:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:WGLOC(@"WG_OK", @"OK") style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)offerRestart {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:WGLOC(@"WG_RESTART_TITLE", @"Restart required")
        message:WGLOC(@"WG_RESTART_MESSAGE", @"Fully close and reopen YouTube Music to apply this setting.") preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:WGLOC(@"WG_CANCEL", @"Cancel") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:WGLOC(@"WG_RESTART", @"Restart") style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        SEL suspend = NSSelectorFromString(@"suspend");
        if ([UIApplication.sharedApplication respondsToSelector:suspend])
            ((void (*)(id, SEL))objc_msgSend)(UIApplication.sharedApplication, suspend);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ exit(0); });
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)toggleEnabled:(UISwitch *)sender {
    if (sender.on && !YTMUWGIsSupportedOS()) {
        sender.on = NO;
        return;
    }
    if (sender.on && !YTMUWGHasProfile()) {
        sender.on = NO;
        [self alert:WGLOC(@"WG_NO_PROFILE_TITLE", @"No profile")
            message:WGLOC(@"WG_NO_PROFILE", @"Import a WireGuard .conf file first.")];
        return;
    }
    YTMUWGSetSettingEnabled(sender.on);
    [self offerRestart];
}

- (void)pickFile {
    NSArray *types = @[@"public.data", @"public.text", @"public.item"];
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initWithDocumentTypes:types inMode:UIDocumentPickerModeImport];
    picker.delegate = self;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;
    BOOL scoped = [url startAccessingSecurityScopedResource];
    NSError *err = nil;
    NSString *text = [NSString stringWithContentsOfURL:url encoding:NSUTF8StringEncoding error:&err];
    if (scoped) [url stopAccessingSecurityScopedResource];
    if (!text) {
        [self alert:WGLOC(@"WG_IMPORT_FAILED", @"Could not import") message:err.localizedDescription ?: @""];
        return;
    }
    [self importText:text fromPasteboard:NO];
}

- (void)importText:(NSString *)text fromPasteboard:(BOOL)pasteboard {
    if (!text.length) {
        [self alert:WGLOC(@"WG_IMPORT_FAILED", @"Could not import")
            message:WGLOC(@"WG_IMPORT_HINT", @"Choose a standard WireGuard .conf file (64 KB or smaller).")];
        return;
    }
    NSString *reason = nil;
    if (!YTMUWGImportProfile(text, &reason)) {
        [self alert:WGLOC(@"WG_IMPORT_FAILED", @"Could not import") message:reason ?: @""];
        return;
    }
    YTMUWGSaveConnection(YTMUWGKindWireGuard, nil, nil, nil, nil, NULL);
    [self reloadState];
    if (YTMUWGSettingEnabled() || YTMUWGActiveThisLaunch()) [self offerRestart];
    else [self alert:WGLOC(@"WG_SAVED", @"Saved") message:WGLOC(@"WG_RESTART_MESSAGE", @"Fully close and reopen YouTube Music to apply this setting.")];
}

- (void)confirmDelete {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:WGLOC(@"WG_RESTART_TITLE", @"Restart required")
        message:WGLOC(@"WG_RESTART_MESSAGE", @"Fully close and reopen YouTube Music to apply this setting.") preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:WGLOC(@"WG_CANCEL", @"Cancel") style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:WGLOC(@"WG_RESTART", @"Restart") style:UIAlertActionStyleDestructive handler:^(UIAlertAction *action) {
        NSString *reason = nil;
        if (!YTMUWGDeleteProfile(&reason)) {
            [self alert:WGLOC(@"WG_SAVE_FAILED", @"Could not save") message:reason ?: @""];
            return;
        }
        SEL suspend = NSSelectorFromString(@"suspend");
        if ([UIApplication.sharedApplication respondsToSelector:suspend])
            ((void (*)(id, SEL))objc_msgSend)(UIApplication.sharedApplication, suspend);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{ exit(0); });
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
