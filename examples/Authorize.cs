// See README.md for a complete setup. Keep the key ring in code or another trusted release asset.
using SystemLocker.Nightflyer;

using var session = NightflyerAuthorizationSession.CreateMemory(new NightflyerConfig {
    SystemId = "abcdefghijklmnopqrst",
    TrustedSigningKeys = new Dictionary<string, string> { ["0123456789ABCDEFGHJKMNPQRS"] = "replace-with-a-32-byte-base64url-ed25519-key" },
});

var result = await session.EasyAuthorizeAsync(
    new NightflyerBinding("1.0.0", "", "your-hwid"),
    requestedOfflineSeconds: 86400,
    licenseKey: "SL-REPLACE");
Console.WriteLine(result.CanProceed ? result.Lease!.ExpiresAt.ToString("O") : result.RecommendedAction);
