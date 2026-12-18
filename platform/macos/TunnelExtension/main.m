#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    @autoreleasepool {
        [NEProvider startSystemExtensionMode];
    }
    dispatch_main();
    return 0;
}
