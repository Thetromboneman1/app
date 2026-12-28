#import "Hooks/FeatureSwitches/FeatureSwitchRules.h"
#import <assert.h>

// Stand-ins for the rule constructors in FeatureSwitches.m, which needs UIKit
// and X's headers. The rule table itself is the real one.
@interface BHTFeatureSwitchRule ()
@property (nonatomic, copy, readwrite) NSSet<NSString*>* keys;
@property (nonatomic, copy, readwrite) NSString* prefix;
@property (nonatomic, copy, readwrite) NSString* suffix;
@property (nonatomic, copy, readwrite) NSString* setting;
@property (nonatomic, strong, readwrite) id enabledValue;
@property (nonatomic, strong, readwrite) id disabledValue;
@property (nonatomic, readwrite) BHTFeatureSwitchPolicy policy;
@end

@implementation BHTFeatureSwitchRule
@end

static BHTFeatureSwitchRule* Rule(NSArray* keys, NSString* setting, id enabled, id disabled,
                                  BHTFeatureSwitchPolicy policy) {
    BHTFeatureSwitchRule* rule = [BHTFeatureSwitchRule new];
    rule.keys = [NSSet setWithArray:keys];
    rule.setting = setting;
    rule.enabledValue = enabled;
    rule.disabledValue = disabled;
    rule.policy = policy;
    return rule;
}

BHTFeatureSwitchRule* BHTFixedSwitches(NSArray<NSString*>* keys, NSNumber* value) {
    return Rule(keys, nil, value, nil, BHTFeatureSwitchPolicySetting);
}
BHTFeatureSwitchRule* BHTSettingSwitches(NSArray<NSString*>* keys, NSString* setting,
                                         NSNumber* enabledValue, NSNumber* disabledValue) {
    return Rule(keys, setting, enabledValue, disabledValue, BHTFeatureSwitchPolicySetting);
}
BHTFeatureSwitchRule* BHTPatternSwitches(NSString* prefix, NSString* suffix, NSString* setting,
                                         NSNumber* enabledValue, NSNumber* disabledValue) {
    BHTFeatureSwitchRule* rule =
        Rule(@[], setting, enabledValue, disabledValue, BHTFeatureSwitchPolicySetting);
    rule.prefix = prefix;
    rule.suffix = suffix;
    return rule;
}
BHTFeatureSwitchRule* BHTTabGateSwitches(NSArray<NSString*>* keys) {
    return Rule(keys, nil, @YES, nil, BHTFeatureSwitchPolicyTabGate);
}
BHTFeatureSwitchRule* BHTBrandedSwitches(NSArray<NSString*>* keys, NSNumber* twitterValue,
                                         NSNumber* otherValue) {
    return Rule(keys, nil, twitterValue, otherValue, BHTFeatureSwitchPolicyBranding);
}
BHTFeatureSwitchRule* BHTPremiumSwitches(NSArray<NSString*>* keys) {
    return Rule(keys, nil, @NO, nil, BHTFeatureSwitchPolicyPremium);
}
BHTFeatureSwitchRule* BHTVerticalBarSwitches(NSArray<NSString*>* keys, id value) {
    return Rule(keys, nil, value, nil, BHTFeatureSwitchPolicyVerticalBar);
}

// The first matching rule wins, as in BHTFeatureSwitchOverrideValue.
static BHTFeatureSwitchRule* RuleForKey(NSString* key) {
    for (BHTFeatureSwitchRule* rule in BHTFeatureSwitchRules()) {
        if ([rule.keys containsObject:key] ||
            (rule.prefix && [key hasPrefix:rule.prefix] &&
             (!rule.suffix || [key hasSuffix:rule.suffix]))) {
            return rule;
        }
    }
    return nil;
}

int main(void) {
    @autoreleasepool {
        // Sharing a photo to Messages must not add X's "From <post link>" item,
        // whatever the user's settings are.
        BHTFeatureSwitchRule* linkBack = RuleForKey(@"ios_photo_share_link_back_enabled");
        assert(linkBack);
        assert(linkBack.policy == BHTFeatureSwitchPolicySetting && !linkBack.setting);
        assert([linkBack.enabledValue isEqual:@NO]);

        puts("Feature switch rule tests passed.");
    }
}
