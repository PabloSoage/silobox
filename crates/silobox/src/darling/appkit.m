// What newer programs ask AppKit for, and the one of Darling does not have.
__attribute__((objc_root_class)) @interface NSObject { id isa; } @end
@interface NSString : NSObject @end
@interface NSButton : NSObject @end
@interface NSStatusBarButton : NSButton @end
@implementation NSStatusBarButton @end
__attribute__((visibility("hidden"))) void *_objc_empty_cache[2];

NSString *const NSAccessibilityMenuBarItemRole = @"AXMenuBarItem";
NSString *const NSAccessibilityTabButtonSubrole = @"AXTabButton";
