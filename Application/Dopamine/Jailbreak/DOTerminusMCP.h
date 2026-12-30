#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// YES when this build/process should run the Terminus MCP server flow instead
// of the Dopamine jailbreak flow. Set by the TerminusMCPMode Info.plist key or
// the TERMINUS_MCP environment variable.
BOOL DOTerminusMCPEnabled(void);

// Parent side: replace this (uid 501) process with a uid-0 copy of the app by
// re-using the SPTM-safe POSIX_SPAWN_SETEXEC transition. Returns an error that
// the caller stores in *errOut; on success the process is replaced and this
// never returns.
NSError *DOMCPRootTransition(NSString *appPath);

// Root child side: verify the file sandbox escape, start the MCP HTTP server
// and never return.
void DOTerminusMCPRunServerInRootChild(void);

NS_ASSUME_NONNULL_END
