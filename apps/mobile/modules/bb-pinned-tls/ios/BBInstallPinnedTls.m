#import "BBInstallPinnedTls.h"

#import <React/RCTHTTPRequestHandler.h>
#import <React/RCTWebSocketModule.h>
#import <SocketRocket/SRSecurityPolicy.h>
#import <SocketRocket/SRWebSocket.h>
#import <react-native-webview/RNCWebViewImpl.h>

#import "BBPinnedTls-Swift.h"

static NSInteger BBPort(NSURL *url)
{
  if (url.port != nil) return url.port.integerValue;
  return [@[ @"http", @"ws" ] containsObject:url.scheme.lowercaseString ?: @""] ? 80 : 443;
}

@interface BBPairedServerPolicy : SRSecurityPolicy
- (instancetype)initWithURL:(NSURL *)url;
@end

@implementation BBPairedServerPolicy {
  NSURL *_url;
}

- (instancetype)initWithURL:(NSURL *)url
{
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  self = [super initWithCertificateChainValidationEnabled:NO];
#pragma clang diagnostic pop
  if (self) _url = url;
  return self;
}

- (BOOL)evaluateServerTrust:(SecTrustRef)serverTrust forDomain:(NSString *)domain
{
  return [BBServerKeyTable.shared accepts:serverTrust host:_url.host ?: @"" port:BBPort(_url)];
}

@end

// Requests that do not go through Expo's fetch: XMLHttpRequest and React Native's own fetch.
@interface RCTHTTPRequestHandler (BBPinnedTls)
@end

@implementation RCTHTTPRequestHandler (BBPinnedTls)

- (void)URLSession:(NSURLSession *)session
    didReceiveChallenge:(NSURLAuthenticationChallenge *)challenge
      completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *_Nullable))completionHandler
{
  if (![BBServerKeyTable.shared answer:challenge completionHandler:completionHandler]) {
    completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
  }
}

@end

void BBInstallPinnedTls(void)
{
  RCTSetCustomSRWebSocketProvider(^SRWebSocket *(NSURLRequest *request) {
    NSURL *url = request.URL;
    if (![BBServerKeyTable.shared hasKeyWithHost:url.host ?: @"" port:BBPort(url)]) {
      return [[SRWebSocket alloc] initWithURLRequest:request];
    }
    return [[SRWebSocket alloc] initWithURLRequest:request securityPolicy:[[BBPairedServerPolicy alloc] initWithURL:url]];
  });
  [RNCWebViewImpl setServerTrustHandler:^BOOL(NSURLAuthenticationChallenge *challenge, RNCWebViewChallengeCompletion completion) {
    return [BBServerKeyTable.shared answer:challenge completionHandler:completion];
  }];
}
