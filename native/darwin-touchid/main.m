#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include "approval-signing.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static NSString *const kServiceName = @"com.sudohelper.keywrap";

static void printUsage(void) {
    fprintf(stderr,
            "Usage:\n"
            "  sudo-helper-touchid --check\n"
            "  sudo-helper-touchid --store-secret --account <id>\n"
            "  sudo-helper-touchid --sign < request.json\n");
}

static int storeSecret(NSString *account) {
    char buf[4096];
    if (!fgets(buf, sizeof(buf), stdin)) {
        fprintf(stderr, "failed to read secret from stdin\n");
        return 1;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    if (len == 0) {
        fprintf(stderr, "empty secret\n");
        return 1;
    }
    NSData *secretData = [NSData dataWithBytes:buf length:len];
    memset(buf, 0, sizeof(buf));

    NSDictionary *query = @{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : kServiceName,
        (__bridge id)kSecAttrAccount : account,
    };
    NSDictionary *attrs = @{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : kServiceName,
        (__bridge id)kSecAttrAccount : account,
        (__bridge id)kSecAttrAccessible : (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        (__bridge id)kSecValueData : secretData,
    };
    OSStatus status = SecItemAdd((__bridge CFDictionaryRef)attrs, NULL);
    if (status == errSecDuplicateItem) {
        NSDictionary *update = @{(__bridge id)kSecValueData : secretData};
        status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)update);
    }
    if (status != errSecSuccess) {
        fprintf(stderr, "Could not store the Keychain secret: %d\n", (int)status);
        return 1;
    }
    return 0;
}

@interface CommandReviewPanel : NSPanel <NSWindowDelegate>
- (void)continueReview:(id)sender;
- (void)cancelReview:(id)sender;
@end

@implementation CommandReviewPanel
- (void)continueReview:(id)sender {
    [NSApp stopModalWithCode:NSModalResponseOK];
}

- (void)cancelReview:(id)sender {
    [NSApp stopModalWithCode:NSModalResponseCancel];
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    [self cancelReview:sender];
    return NO;
}
@end

@interface ReviewContentView : NSView
@property(nonatomic, strong) NSColor *surfaceColor;
@end

@implementation ReviewContentView
- (BOOL)isFlipped {
    return YES;
}

- (void)drawRect:(NSRect)dirtyRect {
    [super drawRect:dirtyRect];
    if (self.surfaceColor != nil) {
        [self.surfaceColor setFill];
        NSRectFill(dirtyRect);
    }
}
@end

static NSString *reviewLabel(NSString *english, NSString *chinese) {
    return [NSLocale.preferredLanguages.firstObject hasPrefix:@"zh"] ? chinese : english;
}

static NSString *reviewString(id value) {
    return [value isKindOfClass:NSString.class] ? value : nil;
}

static NSTextField *reviewField(NSString *title, NSFont *font, NSColor *color) {
    NSTextField *field = [NSTextField labelWithString:title];
    field.font = font;
    field.textColor = color;
    [field sizeToFit];
    return field;
}

static NSStackView *reviewStack(NSArray<NSView *> *views, NSUserInterfaceLayoutOrientation orientation,
                                CGFloat spacing) {
    NSStackView *stack = [NSStackView stackViewWithViews:views];
    stack.orientation = orientation;
    stack.alignment = orientation == NSUserInterfaceLayoutOrientationVertical
        ? NSLayoutAttributeLeading : NSLayoutAttributeCenterY;
    stack.spacing = spacing;
    return stack;
}

static void attachReviewStack(NSStackView *stack, NSView *parent) {
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [parent addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:parent.leadingAnchor],
        [stack.trailingAnchor constraintEqualToAnchor:parent.trailingAnchor],
        [stack.topAnchor constraintEqualToAnchor:parent.topAnchor],
        [stack.bottomAnchor constraintEqualToAnchor:parent.bottomAnchor],
    ]];
}

static NSBox *reviewSeparator(CGFloat width) {
    NSBox *separator = [[NSBox alloc] init];
    separator.boxType = NSBoxSeparator;
    [separator.widthAnchor constraintEqualToConstant:width].active = YES;
    return separator;
}

static NSScrollView *reviewText(NSString *value, NSFont *font, CGFloat width, CGFloat maxHeight,
                                 NSString *accessibilityLabel) {
    NSRect bounds = [value boundingRectWithSize:NSMakeSize(width - 12, CGFLOAT_MAX)
                                       options:NSStringDrawingUsesLineFragmentOrigin | NSStringDrawingUsesFontLeading
                                    attributes:@{NSFontAttributeName: font}];
    CGFloat height = MIN(maxHeight, MAX(ceil(bounds.size.height) + 4, font.pointSize + 5));

    NSScrollView *scroll = [NSTextView scrollableTextView];
    scroll.borderType = NSNoBorder;
    scroll.drawsBackground = NO;
    scroll.hasVerticalScroller = YES;
    scroll.hasHorizontalScroller = NO;
    scroll.autohidesScrollers = YES;
    NSTextView *text = (NSTextView *)scroll.documentView;
    text.editable = NO;
    text.selectable = YES;
    text.drawsBackground = NO;
    text.textContainerInset = NSZeroSize;
    text.textContainer.lineFragmentPadding = 0;
    text.font = font;
    text.textColor = NSColor.labelColor;
    text.string = value;
    [text setAccessibilityLabel:accessibilityLabel];
    [scroll.widthAnchor constraintEqualToConstant:width].active = YES;
    [scroll.heightAnchor constraintEqualToConstant:height].active = YES;
    return scroll;
}

static NSBox *reviewBox(NSStackView *stack, NSColor *background, CGFloat radius, BOOL bordered) {
    NSBox *box = [[NSBox alloc] init];
    box.boxType = NSBoxCustom;
    box.titlePosition = NSNoTitle;
    box.contentViewMargins = NSZeroSize;
    box.cornerRadius = radius;
    box.fillColor = background;
    box.borderWidth = bordered ? 1 : 0;
    box.borderColor = NSColor.separatorColor;
    attachReviewStack(stack, box.contentView);
    NSSize size = stack.fittingSize;
    [box.widthAnchor constraintEqualToConstant:ceil(size.width)].active = YES;
    [box.heightAnchor constraintEqualToConstant:ceil(size.height)].active = YES;
    return box;
}

static NSStackView *reviewIconLabel(NSString *symbolName, NSTextField *label, CGFloat spacing) {
    if (@available(macOS 11.0, *)) {
        NSImage *symbol = [NSImage imageWithSystemSymbolName:symbolName accessibilityDescription:nil];
        if (symbol != nil) {
            NSImageView *icon = [NSImageView imageViewWithImage:symbol];
            icon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:12
                                                                                       weight:NSFontWeightRegular];
            icon.contentTintColor = NSColor.secondaryLabelColor;
            return reviewStack(@[icon, label], NSUserInterfaceLayoutOrientationHorizontal, spacing);
        }
    }
    return reviewStack(@[label], NSUserInterfaceLayoutOrientationHorizontal, 0);
}

static NSView *reviewHeader(CGFloat width) {
    NSTextField *name = reviewField(@"sudo-helper", [NSFont systemFontOfSize:14 weight:NSFontWeightSemibold],
                                     NSColor.labelColor);
    NSStackView *brand = reviewIconLabel(@"terminal", name, 7);
    NSTextField *rootTitle = reviewField(reviewLabel(@"Run as root", @"以 root 执行"),
        [NSFont systemFontOfSize:12 weight:NSFontWeightMedium], NSColor.secondaryLabelColor);
    NSStackView *notice = reviewIconLabel(@"shield", rootTitle, 5);
    NSView *spacer = [[NSView alloc] init];
    NSStackView *header = reviewStack(@[brand, spacer, notice], NSUserInterfaceLayoutOrientationHorizontal, 12);
    [header.widthAnchor constraintEqualToConstant:width].active = YES;
    return header;
}

static NSView *reviewMetadata(NSString *label, NSString *value, CGFloat width) {
    NSTextField *caption = reviewField(label, [NSFont systemFontOfSize:12], NSColor.secondaryLabelColor);
    NSFont *font = [NSFont monospacedSystemFontOfSize:14 weight:NSFontWeightRegular];
    return reviewStack(@[caption, reviewText(value, font, width, 44, label)],
                       NSUserInterfaceLayoutOrientationVertical, 3);
}

static NSView *reviewGrid(NSDictionary *request, CGFloat width) {
    const CGFloat gap = 20;
    CGFloat left = floor((width - gap) / 2);
    CGFloat right = width - gap - left;
    NSString *cwd = request[@"cwd"];
    NSString *keyID = reviewString(request[@"key_id"]);
    BOOL showKey = keyID.length > 0 && ![keyID isEqualToString:@"default"];
    NSGridView *grid = [NSGridView gridViewWithViews:@[
        @[reviewMetadata(reviewLabel(@"SSH Host", @"SSH 主机"), request[@"host"], left),
          reviewMetadata(reviewLabel(@"Server ID", @"服务器 ID"), request[@"server_id"], right)],
        @[reviewMetadata(reviewLabel(@"Working Directory", @"工作目录"),
            cwd.length > 0 ? cwd : reviewLabel(@"Server default", @"服务器默认目录"), showKey ? left : width),
          showKey ? reviewMetadata(reviewLabel(@"Key ID", @"密钥 ID"), keyID, right) : NSGridCell.emptyContentView],
    ]];
    grid.columnSpacing = gap;
    grid.rowSpacing = 8;
    grid.xPlacement = NSGridCellPlacementLeading;
    grid.yPlacement = NSGridCellPlacementTop;
    [grid columnAtIndex:0].width = left;
    [grid columnAtIndex:1].width = right;
    if (!showKey) {
        [grid mergeCellsInHorizontalRange:NSMakeRange(0, 2) verticalRange:NSMakeRange(1, 1)];
    }
    return grid;
}

static NSView *reviewCodeCard(NSString *heading, NSString *value, BOOL command, CGFloat width) {
    const CGFloat inset = 13;
    NSTextField *caption = reviewField(heading, [NSFont systemFontOfSize:12 weight:NSFontWeightMedium],
                                      NSColor.secondaryLabelColor);
    NSStackView *header = command ? reviewIconLabel(@"terminal", caption, 6)
        : reviewStack(@[caption], NSUserInterfaceLayoutOrientationHorizontal, 0);
    header.edgeInsets = NSEdgeInsetsMake(8, inset, 8, inset);

    NSFont *font = [NSFont monospacedSystemFontOfSize:command ? 14 : 13 weight:NSFontWeightRegular];
    NSScrollView *text = reviewText(value, font, width - 2 * inset, 156, heading);
    NSStackView *body = reviewStack(@[text], NSUserInterfaceLayoutOrientationVertical, 0);
    body.edgeInsets = NSEdgeInsetsMake(11, inset, 11, inset);
    NSStackView *group = reviewStack(@[header, reviewSeparator(width), body],
                                     NSUserInterfaceLayoutOrientationVertical, 0);
    return reviewBox(group, NSColor.windowBackgroundColor, 12, YES);
}

static NSView *reviewInput(NSDictionary *request, CGFloat width) {
    id byteCount = request[@"stdin_bytes"];
    if (![byteCount isKindOfClass:NSNumber.class] || [byteCount unsignedLongLongValue] == 0) {
        return reviewField(reviewLabel(@"No standard input", @"无标准输入"),
                           [NSFont systemFontOfSize:12], NSColor.secondaryLabelColor);
    }
    NSString *input = reviewString(request[@"stdin_preview"]) ?: @"";
    NSString *note = reviewString(request[@"stdin_note"]);
    if (note.length > 0) {
        if (input.length > 0 && ![input hasSuffix:@"\n"]) {
            input = [input stringByAppendingString:@"\n"];
        }
        input = [input stringByAppendingString:note];
        NSString *digest = reviewString(request[@"stdin_sha256"]);
        if (digest.length > 0) {
            input = [input stringByAppendingFormat:@"\nSHA-256  %@", digest];
        }
    }
    NSString *heading = [NSString stringWithFormat:reviewLabel(@"Standard Input · %@ bytes", @"标准输入 · %@ 字节"), byteCount];
    return reviewCodeCard(heading, input, NO, width);
}

static NSStackView *reviewBody(NSDictionary *request, CGFloat width) {
    NSString *heading = reviewLabel(@"Command", @"命令");
    NSArray<NSView *> *parts = @[
        reviewHeader(width),
        reviewSeparator(width),
        reviewGrid(request, width),
        reviewSeparator(width),
        reviewCodeCard(heading, request[@"command"], YES, width),
        reviewInput(request, width),
    ];
    return reviewStack(parts, NSUserInterfaceLayoutOrientationVertical, 13);
}

static BOOL showDetailPreview(NSDictionary *review) {
    NSApplication *app = [NSApplication sharedApplication];
    [app setActivationPolicy:NSApplicationActivationPolicyAccessory];

    const CGFloat width = 580;
    const CGFloat margin = 26;
    NSStackView *body = reviewBody(review, width - 2 * margin);
    body.edgeInsets = NSEdgeInsetsMake(18, margin, 15, margin);

    CommandReviewPanel *panel = [[CommandReviewPanel alloc]
        initWithContentRect:NSMakeRect(0, 0, width, 100)
                  styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskFullSizeContentView
                    backing:NSBackingStoreBuffered
                      defer:NO];
    panel.title = reviewLabel(@"Review Remote Command", @"审阅远程命令");
    panel.titleVisibility = NSWindowTitleHidden;
    panel.titlebarAppearsTransparent = YES;
    [panel standardWindowButton:NSWindowCloseButton].hidden = YES;
    [panel standardWindowButton:NSWindowMiniaturizeButton].hidden = YES;
    [panel standardWindowButton:NSWindowZoomButton].hidden = YES;
    panel.level = NSFloatingWindowLevel;
    panel.hidesOnDeactivate = NO;
    panel.delegate = panel;

    NSButton *cancel = [NSButton buttonWithTitle:reviewLabel(@"Cancel", @"取消")
                                         target:panel action:@selector(cancelReview:)];
    cancel.keyEquivalent = @"\033";
    cancel.controlSize = NSControlSizeRegular;
    NSButton *proceed = [NSButton buttonWithTitle:reviewLabel(@"Continue to Touch ID", @"继续到 Touch ID")
                                          target:panel action:@selector(continueReview:)];
    proceed.keyEquivalent = @"\r";
    proceed.controlSize = NSControlSizeRegular;
    panel.defaultButtonCell = (NSButtonCell *)proceed.cell;
    panel.initialFirstResponder = cancel;
    NSStackView *buttons = reviewStack(@[[[NSView alloc] init], cancel, proceed],
                                       NSUserInterfaceLayoutOrientationHorizontal, 8);
    buttons.edgeInsets = NSEdgeInsetsMake(10, margin, 11, margin);
    [buttons.widthAnchor constraintEqualToConstant:width].active = YES;

    NSStackView *layout = reviewStack(@[body, reviewSeparator(width), buttons],
                                      NSUserInterfaceLayoutOrientationVertical, 0);
    ReviewContentView *content = [[ReviewContentView alloc] init];
    content.surfaceColor = NSColor.textBackgroundColor;
    [panel setContentSize:NSMakeSize(width, ceil(layout.fittingSize.height))];
    panel.contentView = content;
    attachReviewStack(layout, content);
    [panel center];
    [app activateIgnoringOtherApps:YES];
    NSModalResponse response = [app runModalForWindow:panel];
    [panel orderOut:nil];
    return response == NSModalResponseOK;
}

static int authenticateOwner(NSString *reason) {
    LAContext *context = [[LAContext alloc] init];
    NSError *availabilityError = nil;
    if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&availabilityError]) {
        fprintf(stderr, "LocalAuthentication unavailable: %s\n",
                availabilityError.localizedDescription.UTF8String ?: "unknown");
        return 1;
    }

    dispatch_semaphore_t finished = dispatch_semaphore_create(0);
    __block BOOL authenticated = NO;
    __block NSError *authenticationError = nil;
    [context evaluatePolicy:LAPolicyDeviceOwnerAuthentication
            localizedReason:reason
                      reply:^(BOOL success, NSError *error) {
                          authenticated = success;
                          authenticationError = error;
                          dispatch_semaphore_signal(finished);
                      }];

    while (dispatch_semaphore_wait(finished, DISPATCH_TIME_NOW) != 0) {
        [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode
                                 beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    }

    if (authenticated) {
        return 0;
    }
    if ([authenticationError.domain isEqualToString:LAErrorDomain] &&
        authenticationError.code == LAErrorUserCancel) {
        return 130;
    }

    fprintf(stderr, "Local authentication failed: %s\n",
            authenticationError.localizedDescription.UTF8String ?: "denied");
    return 1;
}

static NSData *loadWrappingSecret(NSString *account) {
    NSDictionary *query = @{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : kServiceName,
        (__bridge id)kSecAttrAccount : account,
        (__bridge id)kSecReturnData : @YES,
        (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status != errSecSuccess || result == NULL) {
        fprintf(stderr, "Could not read the Keychain secret: %d\n", (int)status);
        return nil;
    }
    return (__bridge_transfer NSData *)result;
}

static NSData *readSigningRequest(void) {
    const NSUInteger maximumRequestSize = 5 * 1024 * 1024;
    NSFileHandle *standardInput = NSFileHandle.fileHandleWithStandardInput;
    NSMutableData *request = [NSMutableData data];
    while (request.length <= maximumRequestSize) {
        NSData *chunk = [standardInput readDataOfLength:64 * 1024];
        if (chunk.length == 0) {
            return [request copy];
        }
        [request appendData:chunk];
    }
    fprintf(stderr, "Signing request exceeds the maximum size\n");
    return nil;
}

static NSString *takeSigningResult(SigningResult result) {
    NSString *value = nil;
    if (result.error_message != NULL) {
        fprintf(stderr, "%s\n", result.error_message);
    } else if (result.value != NULL) {
        value = [NSString stringWithUTF8String:result.value];
    }
    free(result.error_message);
    free(result.value);
    return value;
}

static int reviewAndSign(void) {
    NSData *request = readSigningRequest();
    if (request == nil) {
        return 1;
    }
    NSString *display = takeSigningResult(PrepareApproval((char *)request.bytes, request.length));
    if (display == nil) {
        return 1;
    }

    NSDictionary *approval = [NSJSONSerialization JSONObjectWithData:[display dataUsingEncoding:NSUTF8StringEncoding]
                                                             options:0
                                                               error:NULL];
    if (![approval isKindOfClass:NSDictionary.class]) {
        return 1;
    }
    if (!showDetailPreview(approval[@"review"])) {
        return 130;
    }

    int authStatus = authenticateOwner(approval[@"reason"]);
    if (authStatus != 0) {
        return authStatus;
    }

    NSData *secret = loadWrappingSecret(approval[@"account"]);
    if (secret == nil) {
        return 1;
    }
    NSString *signature = takeSigningResult(SignApproval((char *)request.bytes, request.length,
                                                        (char *)secret.bytes, secret.length));
    if (signature == nil) {
        return 1;
    }
    return printf("%s\n", signature.UTF8String) < 0 ? 1 : 0;
}

static int checkOwnerAuthentication(void) {
    LAContext *context = [[LAContext alloc] init];
    BOOL biometricsAvailable = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:NULL];
    BOOL ownerAuthenticationAvailable = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:NULL];
    printf("touchid_biometrics=%s owner_auth=%s\n",
           biometricsAvailable ? "yes" : "no", ownerAuthenticationAvailable ? "yes" : "no");
    return ownerAuthenticationAvailable ? 0 : 1;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc == 2 && strcmp(argv[1], "--check") == 0) {
            return checkOwnerAuthentication();
        }
        if (argc == 2 && strcmp(argv[1], "--sign") == 0) {
            return reviewAndSign();
        }
        if (argc == 4 && strcmp(argv[1], "--store-secret") == 0 && strcmp(argv[2], "--account") == 0) {
            NSString *account = [NSString stringWithUTF8String:argv[3]];
            if (account.length > 0) {
                return storeSecret(account);
            }
        }

        printUsage();
        return 2;
    }
}
