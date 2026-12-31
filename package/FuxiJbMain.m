// fuxi-jbboot: dedicated rootless jailbreak boot daemon (runs FuxiJbBoot once and stays alive).
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
extern void fxJbBootStart(void);
int main(void) {
    @autoreleasepool {
        fxJbBootStart();
        dispatch_main();
    }
}
