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

static void AssertSetting(NSString* key, NSString* setting, id enabledValue) {
    BHTFeatureSwitchRule* rule = RuleForKey(key);
    assert([rule.setting isEqual:setting]);
    assert([rule.enabledValue isEqual:enabledValue]);
    // Off leaves X's own value alone.
    assert(!rule.disabledValue);
}

int main(void) {
    @autoreleasepool {
        // Sharing a photo to Messages must not add X's "From <post link>" item,
        // whatever the user's settings are.
        BHTFeatureSwitchRule* linkBack = RuleForKey(@"ios_photo_share_link_back_enabled");
        assert(linkBack);
        assert(linkBack.policy == BHTFeatureSwitchPolicySetting && !linkBack.setting);
        assert([linkBack.enabledValue isEqual:@NO]);

        // The refresh X shows on launch stays at X's default, off (#341).
        BHTFeatureSwitchRule* bootRefresh =
            RuleForKey(@"ios_home_timeline_visible_first_boot_refresh_enabled");
        assert(!bootRefresh.setting && [bootRefresh.enabledValue isEqual:@NO]);

        // High-quality media also lifts X's caps on the quality videos start at (#444).
        AssertSetting(@"ios_tav_start_bitrate_cap_inline_enabled", @"auto_highest_load", @NO);
        AssertSetting(@"ios_tav_start_bitrate_cap_immersive_enabled", @"auto_highest_load", @NO);
        AssertSetting(@"ios_tav_immersive_vod_raised_max_resolution_enabled", @"auto_highest_load",
                      @YES);
        for (NSString* key in @[
                 @"ios_tav_autoplay_bitrate_for_high_quality",
                 @"ios_tav_autoplay_bitrate_for_high_quality_on_wifi",
             ]) {
            BHTFeatureSwitchRule* rule = RuleForKey(key);
            assert([rule.setting isEqual:@"auto_highest_load"] && !rule.disabledValue);
            // Well above X's 2.5 Mbps.
            assert([rule.enabledValue doubleValue] >= 25000000);
        }

        // Hiding Grok Bot in Chat (#427).
        AssertSetting(@"xchat_grok_bots", @"hide_grok_bot_chat", @NO);
        AssertSetting(@"xchat_grok_bots_connect_on_start", @"hide_grok_bot_chat", @NO);

        // A key in two rules only ever gets the first one's value.
        NSMutableSet* seen = [NSMutableSet set];
        for (BHTFeatureSwitchRule* rule in BHTFeatureSwitchRules()) {
            for (NSString* key in rule.keys) {
                if ([seen containsObject:key]) {
                    fprintf(stderr, "%s is in two rules\n", key.UTF8String);
                    assert(NO);
                }
                [seen addObject:key];
            }
        }
        puts("Feature switch rule tests passed.");
    }
}
